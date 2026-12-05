# g2suri/tools:2 = g2suri/tools:1 with the sha3 gem pinned to the 1.x API dnscat2 0.07's server expects (SHA3::Digest::SHA256)
FROM g2suri/tools:1
RUN gem uninstall -a -x sha3 && gem install --no-document sha3 -v 1.0.5
LABEL attack-us26-b2="g2suri"
