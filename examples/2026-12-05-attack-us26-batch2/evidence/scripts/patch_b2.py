import sys
H=sys.argv[1]
p=H+'/scripts-b2/fp_run.sh'; s=open(p).read()
old='for d in et et2 mmt-run; do ln -sfn "$(readlink -f "$ATT_EXP/$d")" "$FP_EXP/$d"; done'
assert old in s
s=s.replace(old, '''for d in et et2; do [ -e "$ATT_EXP/$d" ] && ln -sfn "$(readlink -f "$ATT_EXP/$d")" "$FP_EXP/$d"; done
# b2: the MMT Docker shim bind-mounts the realpath of the cwd but runs with -w "$PWD", so mmt-run must be a
# real directory, not a symlink: copy the compiled rules (both copies are hashed below)
rm -rf "$FP_EXP/mmt-run"; mkdir -p "$FP_EXP/mmt-run/rules"; cp -p "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP/mmt-run/rules/"''')
old2=r'''    "$ATT_BUNDLE"/mmt-rules/*.xml "$ATT_EXP"/mmt-run/rules/*.so \
    "$ATT_EXP/et2/conf/et2-default.rules" "$ATT_EXP/et2/conf/et2-max.rules" "$ATT_EXP/et/enabled.rules" 2>&1 \
'''
assert old2 in s, 'old2'
s=s.replace(old2,r'''    "$ATT_BUNDLE"/mmt-rules/*.xml "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP"/mmt-run/rules/*.so 2>&1 \
''')
open(p,'w').write(s)
p=H+'/scripts-b2/fp_score.py'; s=open(p).read()
old='BUNDLE = os.path.dirname(os.path.dirname(HERE))'
assert old in s
s=s.replace(old,'BUNDLE = os.environ.get("ATT_BUNDLE") or os.path.dirname(os.path.dirname(HERE))   # b2: batch-2 bundle from env\nFP_SUBSET = os.environ.get("FP_SUBSET_DIR", f"{BUNDLE}/evidence/fp-subset")   # b2: manifests of the pilot bundle')
old='    d = f"{BUNDLE}/evidence/fp-subset"'
assert old in s
s=s.replace(old,'    d = FP_SUBSET')
open(p,'w').write(s)
print("patched")
