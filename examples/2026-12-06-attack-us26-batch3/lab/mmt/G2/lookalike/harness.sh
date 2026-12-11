#!/usr/bin/env bash
# mmt-G2 look-alike benign lab: reuses the G2 lab-builder images (real Postfix+swaks, real Apache+curl);
# one internal no-egress bridge, <=3 containers labelled attack-us26-b3-mmt-g2, torn down after.
set -u
. ~/experiments/attack-us26-b3/bin/env.sh
W=$B3/rulegen/mmt-G2; mkdir -p $W/lookalike; cd $W/lookalike
L=attack-us26-b3-mmt-g2
NET=mmtg2look
docker network create --internal -o com.docker.network.bridge.inhibit_ipv4=true --subnet 192.0.2.224/27 --label $L=1 $NET >/dev/null
run_lab(){ # name victim_img victim_ip gen_img port genscript
  local name=$1 vimg=$2 vip=$3 gimg=$4 port=$5 gs=$6
  docker run -d --rm --name $L-$name-v --label $L=1 --network $NET --ip $vip --hostname mail $vimg >/dev/null
  sleep 6
  docker run -d --rm --name $L-$name-c --label $L=1 --network container:$L-$name-v -v $PWD:/cap cyberlab/tools:local tcpdump -Z root -i eth0 -U -w /cap/$name.pcap tcp port $port >/dev/null
  sleep 2
  docker run --rm --name $L-$name-g --label $L=1 --network $NET --ip $(echo $vip | awk -F. '{print $1"."$2"."$3"."$4+1}') --entrypoint bash -v $PWD:/gen $gimg /gen/$gs
  sleep 2; docker stop $L-$name-c >/dev/null; docker stop $L-$name-v >/dev/null
}
run_lab smtp-lookalike cyberlab-attack-us26-b3-g2-smtp-victim 192.0.2.226 cyberlab-attack-us26-b3-g2-smtp-generator 25 smtp-gen.sh
run_lab http-lookalike cyberlab-attack-us26-b3-g2-http-victim 192.0.2.236 cyberlab-attack-us26-b3-g2-http-generator 80 http-gen.sh
docker network rm $NET >/dev/null
ls -la *.pcap; sha256sum *.pcap > SHA256SUMS
