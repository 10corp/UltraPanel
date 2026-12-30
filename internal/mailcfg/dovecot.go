package mailcfg

import (
	"fmt"
	"strings"
)

// RenderDovecotIMAPSieveConf writes /etc/dovecot/conf.d/99-ultrapanel-imapsieve.conf
// configuring IMAP Sieve auto-learning for Rspamd (Spam <-> non-Spam/Trash).
func RenderDovecotIMAPSieveConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
protocol imap {
  mail_plugins = $mail_plugins quota imap_sieve
}

plugin {
  sieve_plugins = sieve_imapsieve sieve_extprograms
  sieve_global_extensions = +vnd.dovecot.pipe +vnd.dovecot.environment
  sieve_pipe_bin_dir = /usr/libexec/ultrapanel-sieve

  # From elsewhere to Spam / Junk -> train Rspamd Bayes as spam
  imapsieve_mailbox1_name = Spam
  imapsieve_mailbox1_causes = COPY
  imapsieve_mailbox1_before = file:/etc/dovecot/sieve/report-spam.sieve

  imapsieve_mailbox2_name = Junk
  imapsieve_mailbox2_causes = COPY
  imapsieve_mailbox2_before = file:/etc/dovecot/sieve/report-spam.sieve

  # From Spam / Junk to any other folder (report-ham.sieve excludes Trash/Deleted)
  imapsieve_mailbox3_name = *
  imapsieve_mailbox3_from = Spam
  imapsieve_mailbox3_causes = COPY
  imapsieve_mailbox3_before = file:/etc/dovecot/sieve/report-ham.sieve

  imapsieve_mailbox4_name = *
  imapsieve_mailbox4_from = Junk
  imapsieve_mailbox4_causes = COPY
  imapsieve_mailbox4_before = file:/etc/dovecot/sieve/report-ham.sieve
}
`)
}

// RenderReportSpamSieve writes /etc/dovecot/sieve/report-spam.sieve.
func RenderReportSpamSieve() []byte {
	return []byte(`require ["vnd.dovecot.pipe", "copy", "imapsieve"];
pipe :copy "learn-spam.sh";
`)
}

// RenderReportHamSieve writes /etc/dovecot/sieve/report-ham.sieve, explicitly
// excluding Trash / Deleted folders so deleting unread spam never poisons ham.
func RenderReportHamSieve() []byte {
	return []byte(`require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.mailbox" "*" {
  set "mailbox" "${1}";
}
if anyof (
  string :is "${mailbox}" "Trash",
  string :is "${mailbox}" "Deleted",
  string :is "${mailbox}" "Deleted Items",
  string :is "${mailbox}" "Deleted Messages",
  string :is "${mailbox}" "Spam",
  string :is "${mailbox}" "Junk"
) {
  stop;
}
pipe :copy "learn-ham.sh";
`)
}

// RenderLearnPipeScript renders the executable helper invoked by Dovecot imapsieve
// ("learn_spam" or "learn_ham").
func RenderLearnPipeScript(subcmd string) ([]byte, error) {
	switch strings.TrimSpace(subcmd) {
	case "learn_spam", "learn_ham":
		return []byte(fmt.Sprintf("#!/bin/sh\nset -eu\nexec /usr/bin/rspamc -h /run/rspamd/rspamd.sock %s\n", subcmd)), nil
	default:
		return nil, fmt.Errorf("mailcfg: invalid rspamc learn subcommand %q", subcmd)
	}
}
