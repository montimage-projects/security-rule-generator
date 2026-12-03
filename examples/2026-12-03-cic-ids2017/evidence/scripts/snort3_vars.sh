# Snort 3 network variables for this harness, applied with --lua after snort.lua: snort.lua copies
# HOME_NET='any' into default_variables.nets, which ips.variables references, so the table entries
# are overridden in place. EXTERNAL_NET = !HOME_NET, every *_SERVERS = HOME_NET (as snort_defaults.lua).
# Snort 3 concatenates the --lua chunks without a separator, hence the leading and trailing ";".
SNORT_VARS_LUA="; default_variables.nets.HOME_NET='$CIC_HOME_NET' default_variables.nets.EXTERNAL_NET='!$CIC_HOME_NET' for _,k in ipairs({'DNS_SERVERS','FTP_SERVERS','HTTP_SERVERS','SIP_SERVERS','SMTP_SERVERS','SQL_SERVERS','SSH_SERVERS','TELNET_SERVERS'}) do default_variables.nets[k]='$CIC_HOME_NET' end;"
export SNORT_VARS_LUA
