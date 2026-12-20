#!/bin/bash
# usage: run_mitm.sh MODE
HERE=$(cd "$(dirname "$0")" && pwd); S=$HERE; export ATTACK_OUT=${ATTACK_OUT:-$HERE/../out}; mkdir -p "$ATTACK_OUT"; ATTACK_OUT=$(cd "$ATTACK_OUT" && pwd); export ATTACK_OUT
BIN=${CHAT_BIN:-$HERE/../../target/debug/examples/chat}
MODE=$1; D=$ATTACK_OUT/run-$MODE; rm -rf $D; mkdir -p $D; cd $D
mkfifo bob.in alice.in
( exec 3<>bob.in; exec 4<>alice.in; sleep 45 ) &
$BIN listen bob --dir $D/data > bob.out 2>&1 < bob.in &
BOB=$!
sleep 1
python3 $S/mitm.py $MODE > proxy.out 2>&1 &
PROXY=$!
sleep 1
$BIN connect alice --dir $D/data --addr 127.0.0.1:7001 $2 > alice.out 2>&1 < alice.in &
ALICE=$!
sleep 1.5
for i in 1 2 3; do echo "alice-msg-$i" > alice.in; sleep 0.6; done
for i in 1 2 3; do echo "bob-msg-$i" > bob.in; sleep 0.6; done
echo "alice-msg-4" > alice.in; sleep 0.6
echo "bob-msg-4" > bob.in; sleep 0.8
echo "---- BOB sees:"; grep -v "^pqratchet\|safety number\|compare it" bob.out
echo "---- ALICE sees:"; grep -v "^pqratchet\|safety number\|compare it" alice.out
echo "---- alive: bob=$(kill -0 $BOB 2>/dev/null && echo yes || echo NO) alice=$(kill -0 $ALICE 2>/dev/null && echo yes || echo NO)"
kill $ALICE $BOB $PROXY 2>/dev/null; sleep 0.5; pkill -f "mitm.py" 2>/dev/null; true
