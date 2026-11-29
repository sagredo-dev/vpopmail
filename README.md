# `VpopMail`

`VpopMail` is a set of programs for creating and managing multiple virtual domains on a qmail server,
with full support for many POP/IMAP servers.

Following the abandonment of the Inter7 project by its original authors (2013), the `VpopMail` codebase has been updated via patches released by various programmers.
In 2022, [TLK games](https://github.com/brunonymous/vpopmail) initiated an update project, incorporating all patches available online -including my own- along with
other enhancements. Following the abandonment of that project in 2024, I decided to take over the maintenance of `VpopMail`, starting from version 5.6.2.
Further information regarding the authors can be found in the [Changelog.md](Chnagelog.md) file, while the log on my [GitHub](https://github.com/sagredo-dev/vpopmail)
repository preserves the historical attribution for all commits, as sourced from [DerDakon/vpopmail](https://github.com/DerDakon/vpopmail).

## Updates with respect to the original 5.4.33 version

These are the main modifications to the original VpopMail program released by Inter7 (more info in the [Changelog.md](Chnagelog.md) file):

- `sql-aliasdomains`, which makes `VpopMail` save the aliasdomains to MySQL. This makes the `dovecot` sql auth driver aware of the aliasdomains, provided that you modify
  the sql query as well (see [here](doc/README.sql-aliasdomains.md) for more info).

- `dovecot-sql-procedures` is an extension of the previous one for those who have one table for each domain (`--disable-many-domains`).
  In this case the `dovecot`'s sql auth driver must use customized queries to connect to the sql database. With this feature `vpopmail` installs the sql procedures and
  functions in the database when you create a new domain. The procedures can be called by `dovecot` to perform the auth. More info [here](doc/README.dovecor-sql-procedures.md).
  
- Former _defaultdelivery_ feature is now enabled by default. The `vdelivermail` program has been widely revised over the years. In version 5.7.x [Rohan Carly](https://github.com/rohan-bb69) added the
  _etc/vdefaultdelivery_ file, which holds the default delivery program; a `:default` sql `valias` executes this same file. `vdelivermail` has now an 
  _etc/vdelivermail.ini_ configuration file and log capabilities in `json` format.  
  Have a look to [doc/README.defaultdelivery.md](doc/README.defaultdelivery.md).
  
- Password hashing has been improved by [yitzhaq](https://github.com/yitzhaq). Now `vpopmail` offers SHA-512 (by TLK games guys), `libcrypt` and `Argon2id` hashes, which are stronger than the original MD5. [yitzhaq](https://github.com/yitzhaq) also committed several bug and security fixes.

- A password strength feature, realized ages ago by Matt Brookings, was added to the codebase.

- The MySQL database schema has been revised by switching all `char` columns to `varchar`.
  
- The s/qmail _cdb_ feature gets `vpopmail` to locate correctly the `qmail` _assign.cdb_ for s/qmail users.
  
- The _recipient check_ feature can be used with Erwin Hoffmann's [s/qmail](https://www.fehcom.de/sqmail/sqmail.html) to accomplish the recipient check. 
  Look [here](doc/README/vrcptcheck.md) for more info.

- A fix to the following issues (patch by Ali Erturk TURKER):
    - vdelivermail.c checks spamassassin permissions, instead of maildrop permissions.
    - vopen_smtp_relay() return values corrected, so that open_smtp_relay() can detect and report database connection errors (vmysql.c, voracle.pc, vpgsql.c)
    - vdel_limits() core-dumps if a database connection is not available beforehand. (vmysql.c, voracle.pc)

- Several bug fixes and adjustments to compile with latest gcc and clang (any help appreciated).


## Upgrading

Latest 5.7 version of `Vpopmail` requires `inih` (to read _vdelivermail.ini_) and `cjson`. `libcurl` (to read the Date: header in the logs) is an optional dependency.

For the upgrading notes, please refer to [UPGRADE.md](doc/UPGRADE.md).

## Usage for `s/qmail` users

The location of the users' cdb file in [`s/qmail`](https://www.fehcom.de/sqmail/sqmail.html) is `assign.cdb`.
Therefore `s/qmail` users have to configure `vpopmail` by adding the following to the configure command:

```
--enable-qmail-cdb-name=assign.cdb
```

`s/qmail` users can use the [`vrcptcheck`](https://github.com/sagredo-dev/vpopmail/blob/main/vrcptcheck.c) program to
perform the recipient check, provided that `qmail-smtpd` is run as the `vpopmail` user.
Just call the program within `control/recipients` as follows:

```
echo "*|/path/to/vpopmail/bin/vrcptcheck" >> /var/qmail/control/recipients
```

## More info and support

To find more info and ask for support post a comment in [my blog](https://notes.sagredo.eu/en/qmail-notes-185/installing-and-configuring-vpopmail-81.html).
