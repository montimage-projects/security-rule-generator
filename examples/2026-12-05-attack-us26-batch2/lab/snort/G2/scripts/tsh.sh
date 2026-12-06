#!/bin/bash
# usage: tsh.sh <pcap relative to repo> <tshark args...>  (tools image, no network)
W=~/experiments/attack-us26-b2/rulegen/snort-G2/repo
p=$1; shift
docker run --rm --network none --user $(id -u):$(id -g) -v $W:/r:ro -w /r cyberlab/tools:local tshark -r "$p" "$@"
