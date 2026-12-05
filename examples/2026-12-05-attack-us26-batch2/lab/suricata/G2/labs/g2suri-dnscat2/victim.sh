cd /opt/dnscat2/server
# Ruby 3.2 compatibility shim only (dnscat2 0.07 predates the Fixnum/Bignum removal); wire format untouched
echo 'Fixnum=Integer unless defined?(Fixnum); Bignum=Integer unless defined?(Bignum)' > /tmp/compat.rb
exec ruby -r/tmp/compat.rb dnscat2.rb --dns 'host=0.0.0.0,port=53,domain=c2.example.test' --no-cache --security=open
