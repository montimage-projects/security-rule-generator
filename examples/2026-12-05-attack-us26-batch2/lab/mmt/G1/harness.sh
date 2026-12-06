#!/usr/bin/env bash
# MMT-G1 isolated capture harness (issue #91 batch 2). Internal no-egress bridge, lab hosts only.
set -u
NET=mmtg1net; SUB=203.0.113.64/27; VIP=203.0.113.66; AIP=203.0.113.67
W=~/experiments/attack-us26-b2/rulegen/mmt-G1; OUT=$W/pcap; mkdir -p "$OUT"
TOOLS=attack-us26-b2-mmtg1/gen:local
CAPIMG=cyberlab/tools:local
NGINX=nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
LBL="--label attack-us26-b2=mmtg1"
up(){
  docker network inspect $NET >/dev/null 2>&1 || \
    docker network create --driver bridge --internal -o com.docker.network.bridge.inhibit_ipv4=true --subnet $SUB $LBL $NET >/dev/null
  docker inspect mmtg1-victim >/dev/null 2>&1 || \
    docker run -d --name mmtg1-victim $LBL --network $NET --ip $VIP $NGINX >/dev/null
  docker inspect mmtg1-gen >/dev/null 2>&1 || \
    docker run -d --name mmtg1-gen $LBL --network $NET --ip $AIP --cap-add NET_RAW \
      -v $W/gen.py:/gen.py:ro -v $W/src:/src:ro -e IFACE=eth0 -e VIP=$VIP -e AIP=$AIP $TOOLS sleep 1800 >/dev/null
  VMAC=$(docker inspect -f '{{.NetworkSettings.Networks.mmtg1net.MacAddress}}' mmtg1-victim)
  echo "VMAC=$VMAC"
}
cap(){
  local name="$1"; local cmd="$2"; local secs="${3:-4}"
  local VMAC=$(docker inspect -f '{{.NetworkSettings.Networks.mmtg1net.MacAddress}}' mmtg1-victim)
  docker rm -f mmtg1-cap >/dev/null 2>&1
  docker run -d --name mmtg1-cap $LBL --network container:mmtg1-gen -v $OUT:/cap $CAPIMG \
    tcpdump -i eth0 -n -s0 -U -w /cap/$name.pcap "ip or arp" >/dev/null
  docker exec mmtg1-gen sh -c 'pkill -9 -f gen.py 2>/dev/null; pkill -9 -f goldeneye 2>/dev/null; pkill -9 hping3 2>/dev/null; true'
  sleep 1.5
  docker exec -e VMAC=$VMAC mmtg1-gen sh -c "timeout $secs $cmd" >/dev/null 2>&1
  docker exec mmtg1-gen sh -c 'pkill -9 -f gen.py 2>/dev/null; pkill -9 -f goldeneye 2>/dev/null; pkill -9 hping3 2>/dev/null; true'
  sleep 1.2
  docker stop mmtg1-cap >/dev/null 2>&1; docker rm mmtg1-cap >/dev/null 2>&1
  local f=$OUT/$name.pcap
  echo "$name  $(du -h $f 2>/dev/null | cut -f1)  $(docker run --rm --network none -v $OUT:/cap $CAPIMG sh -c "tcpdump -r /cap/$name.pcap -nn 2>/dev/null | wc -l") pkts"
}
down(){ docker rm -f mmtg1-gen mmtg1-victim mmtg1-cap >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; echo "torn down"; }
"$@"
