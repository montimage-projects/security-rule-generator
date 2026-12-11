import json,sys
L=sys.argv[1]
p=L+'/client-image/run.sh'; s=open(p).read()
new = r'''  gpo-refresh-benign)
    echo "### Benign Group Policy client refresh (MS-GPOL GPO Search wire shape): DN-filter LDAP search + gpt.ini read"
    run ldapsearch -x -H "ldap://$DC_IP" -D "$ADMIN@$REALM" -w "$PASS" -b "CN=Policies,CN=System,$BASE" '(|(distinguishedName=CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test))' nTSecurityDescriptor cn displayName gPCFileSysPath versionNumber gPCMachineExtensionNames gPCUserExtensionNames gPCFunctionalityVersion flags gPCWQLFilter objectClass
    run smbclient "//$DC_IP/sysvol" -U "$REALM\\$ADMIN%$PASS" -c 'cd lab.test\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}; lcd /tmp; get GPT.INI gpt.ini'
    ;;
  smb-browse-benign)
    echo "### Benign SMB browsing: list the share, enter a folder, open two documents (normal user work)"
    run smbclient "//$DC_IP/data" -U "$REALM\\$ADMIN%$PASS" -c 'ls; cd reports; ls; lcd /tmp; get report.docx; get q4-notes.txt'
    ;;
'''
assert '  benign)\n' in s
s=s.replace('  benign)\n', new+'  benign)\n',1)
open(p,'w').write(s)
e=json.load(open(L+'/expect.json'))
e['traces']['gpo-refresh-benign.pcap']=[{"filter":"ldap","min":1,"endpoints":2},{"filter":"frame contains \"gPCFileSysPath\"","min":1,"claim":"MS-GPOL-shaped GPO search (distinguishedName filter, gPCFileSysPath attribute): benign look-alike"}]
e['traces']['smb-browse-benign.pcap']=[{"filter":"smb2","min":1,"endpoints":2},{"filter":"smb2.cmd == 5","min":2,"claim":"SMB2 CREATE of two documents during normal browsing: benign look-alike"}]
json.dump(e,open(L+'/expect.json','w'),indent=2)
