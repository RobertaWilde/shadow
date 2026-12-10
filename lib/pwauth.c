/*
 * SPDX-FileCopyrightText: 1992 - 1994, Julianne Frances Haugh
 * SPDX-FileCopyrightText: 1996 - 2000, Marek Michałkiewicz
 * SPDX-FileCopyrightText: 2003 - 2006, Tomasz Kłoczko
 * SPDX-FileCopyrightText: 2008 - 2009, Nicolas François
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config.h"

#ifndef USE_PAM
#ident "$Id$"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

#include "agetpass.h"
#include "chkhash.h"
#include "defines.h"
#include "io/syslog.h"
#include "prototypes.h"
#include "pwauth.h"
#include "getdef.h"
#include "pwio.h"
#include "shadowio.h"
#include "string/sprintf/stprintf.h"
#include "string/strcmp/streq.h"
#include "string/strcmp/strprefix.h"

#ifdef SKEY
#include <skey.h>
#endif


#ifdef __linux__		/* standard password prompt by default */
static const char *PROMPT = gettext_noop ("Password: ");
#else
static const char *PROMPT = gettext_noop ("%s's Password: ");
#endif


/*
 * hash_method - name of the crypt(3) method used by a hash, for logging
 */
static const char *
hash_method(const char *hash)
{
	hash = strprefix(hash, "!") ?: hash;

	if (!strprefix(hash, "$"))
		return "DES";

	switch (hash[1])
	{
		case '1':
			return "MD5";
		case '2':
			return "BCRYPT";
		case '5':
			return "SHA256";
		case '6':
			return "SHA512";
		case 'y':
			return "YESCRYPT";
		default:
			return "UNKNOWN";
	}
}


/*
 * rehash_legacy_password - upgrade a legacy password hash
 *
 *	After a successful authentication against a deprecated hash
 *	(DES or MD5), re-encrypt the cleartext password with the system
 *	default method and update the shadow (or passwd) database, so
 *	that the migration happens transparently when the user logs in.
 *	Failures are logged and never affect the authentication result.
 */
static void
rehash_legacy_password(const char *user, const char *cipher, const char *clear)
{
	const char          *salt;
	char                *newhash;
	bool                ok;

	if (!is_legacy_hash(cipher))
		return;

	salt = crypt_make_salt(NULL, NULL);
	if (NULL == salt) {
		SYSLOG(LOG_ERR,
		       "cannot rehash password for '%s': cannot generate salt",
		       user);
		return;
	}
	if (is_legacy_hash(salt)) {
		/* The system default method is itself legacy; nothing to gain. */
		return;
	}

	newhash = pw_encrypt(clear, salt);
	if (NULL == newhash) {
		SYSLOGE(LOG_ERR, "cannot rehash password for '%s'", user);
		return;
	}

	ok = false;
	if (spw_file_present()) {
		const struct spwd  *sp;
		struct spwd        spwent;

		if (spw_lock() == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': cannot lock %s",
			       user, spw_dbname());
			return;
		}
		if (spw_open(O_RDWR) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': cannot open %s",
			       user, spw_dbname());
			(void) spw_unlock(true);
			return;
		}
		sp = spw_locate(user);
		if (NULL == sp) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': no entry in %s",
			       user, spw_dbname());
		} else {
			spwent = *sp;
			spwent.sp_pwdp = newhash;
			spwent.sp_lstchg = gettime() / DAY;
			if (0 == spwent.sp_lstchg) {
				spwent.sp_lstchg = -1;
			}
			if (spw_update(&spwent) == 0) {
				SYSLOG(LOG_ERR,
				       "cannot rehash password for '%s': cannot update %s",
				       user, spw_dbname());
			} else {
				ok = true;
			}
		}
		if (spw_close(true) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': failure while writing %s",
			       user, spw_dbname());
			ok = false;
		}
		if (spw_unlock(true) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': failed to unlock %s",
			       user, spw_dbname());
		}
	} else {
		const struct passwd  *pw;
		struct passwd        pwent;

		if (pw_lock() == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': cannot lock %s",
			       user, pw_dbname());
			return;
		}
		if (pw_open(O_RDWR) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': cannot open %s",
			       user, pw_dbname());
			(void) pw_unlock(true);
			return;
		}
		pw = pw_locate(user);
		if (NULL == pw) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': no entry in %s",
			       user, pw_dbname());
		} else {
			pwent = *pw;
			pwent.pw_passwd = newhash;
			if (pw_update(&pwent) == 0) {
				SYSLOG(LOG_ERR,
				       "cannot rehash password for '%s': cannot update %s",
				       user, pw_dbname());
			} else {
				ok = true;
			}
		}
		if (pw_close(true) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': failure while writing %s",
			       user, pw_dbname());
			ok = false;
		}
		if (pw_unlock(true) == 0) {
			SYSLOG(LOG_ERR,
			       "cannot rehash password for '%s': failed to unlock %s",
			       user, pw_dbname());
		}
	}

	if (ok) {
		SYSLOG(LOG_INFO,
		       "password for '%s' rehashed from %s to the system default method",
		       user, hash_method(cipher));
	}
}


/*
 * pw_auth - perform getpass/crypt authentication
 *
 *	pw_auth gets the user's cleartext password and encrypts it
 *	using the salt in the encrypted password. The results are
 *	compared.
 */

int
pw_auth(const char *cipher, const char *user)
{
	int          retval;
	char         prompt[1024];
	char         *clear;
	const char   *cp;
	const char   *encrypted;
	const char   *input;

#ifdef	SKEY
	bool         use_skey = false;
	char         challenge_info[40];
	struct skey  skey;
#endif

	/*
	 * WARNING:
	 *
	 * When we are logging in a user with no ciphertext password,
	 * we don't prompt for the password or anything.  In reality
	 * the user could just hit <ENTER>, so it doesn't really
	 * matter.
	 */

	if ((NULL == cipher) || streq(cipher, "")) {
		return 0;
	}

#ifdef	SKEY
	/*
	 * If the user has an S/KEY entry show them the pertinent info
	 * and then we can try validating the created ciphertext and the SKEY.
	 * If there is no SKEY information we default to not using SKEY.
	 */

# ifdef SKEY_BSD_STYLE
	/*
	 * Some BSD updates to the S/KEY API adds a fourth parameter; the
	 * sizeof of the challenge info buffer.
	 */
#  define skeychallenge(s,u,c) skeychallenge(s,u,c,sizeof(c))
# endif

	if (skeychallenge (&skey, user, challenge_info) == 0) {
		use_skey = true;
	}
#endif

	/*
	 * Prompt for the password as required.
	 */

	cp = getdef_str ("LOGIN_STRING");
	if (NULL == cp) {
		cp = _(PROMPT);
	}
#ifdef	SKEY
	if (use_skey) {
		printf ("[%s]\n", challenge_info);
	}
#endif

	stprintf_a(prompt, cp, user);
	clear = agetpass(prompt);
	input = (clear == NULL) ? "" : clear;

	/*
	 * Convert the cleartext password into a ciphertext string.
	 * If the two match, the return value will be zero, which is
	 * SUCCESS. Otherwise we see if SKEY is being used and check
	 * the results there as well.
	 */

	encrypted = pw_encrypt (input, cipher);
	if (NULL != encrypted) {
		retval = strcmp (encrypted, cipher);
	} else {
		SYSLOGE(LOG_WARN,
		        "cannot verify password for '%s': cannot crypt with the stored hash",
		        user);
		retval = -1;
	}

	if (0 == retval) {
		rehash_legacy_password(user, cipher, input);
	}

#ifdef  SKEY
	/*
	 * If (1) The password fails to match, and
	 * (2) The password is empty and
	 * (3) We are using OPIE or S/Key, then
	 * ...Re-prompt, with echo on.
	 * -- AR 8/22/1999
	 */
	if ((0 != retval) && streq(input, "") && use_skey) {
		erase_pass(clear);
		clear = agetpass(prompt);
		input = (clear == NULL) ? "" : clear;
	}

	if ((0 != retval) && use_skey) {
		int passcheck = -1;

		if (skeyverify (&skey, input) == 0) {
			passcheck = skey.n;
		}
		if (passcheck > 0) {
			retval = 0;
		}
	}
#endif
	erase_pass(clear);

	return retval;
}
#else				/* !USE_PAM */
extern int ISO_C_forbids_an_empty_translation_unit;
#endif				/* !USE_PAM */
