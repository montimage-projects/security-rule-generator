#!/bin/sh
# T1482: dsquery * -filter "(objectClass=trustedDomain)" -attr * ; sent here by ldapsearch (cleartext simple bind) as a stand-in client.
sleep 4
B='dc=lab,dc=local'
case "$MODE" in
attack)
  ldapsearch -x -H ldap://victim -b "$B" '(objectClass=trustedDomain)' '*'
  ldapsearch -x -H ldap://victim -b "$B" '(objectCategory=trustedDomain)' cn trustPartner trustDirection trustType
  ldapsearch -x -H ldap://victim -b "$B" '(&(objectClass=trustedDomain)(trustAttributes=*))' trustPartner ;;
benign)
  ldapsearch -x -H ldap://victim -b "$B" '(objectClass=domain)'
  ldapsearch -x -H ldap://victim -b "$B" '(&(objectClass=user)(sAMAccountName=alice))' cn mail
  ldapsearch -x -H ldap://victim -b "$B" '(objectClass=inetOrgPerson)' cn
  ldapsearch -x -H ldap://victim -b "ou=people,$B" '(uid=alice)'
  ldapsearch -x -H ldap://victim -b "$B" '(objectClass=organizationalUnit)' ou
  ldapsearch -x -H ldap://victim -s base -b '' '(objectClass=*)' namingContexts ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done $MODE
