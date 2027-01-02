# branch_search.py EXE LIST NAME [RUNS]
# An equal test result says nothing about a branch that was never taken. This runs the difference test with calls
# (difftest_calls.py, with memory on demand), counts the basic blocks of the original that ran in an equal comparison, and
# then searches for the others: at a branch with a side that never ran, the value it compares is changed where it came
# from (test memory, an argument, the answer of a stand-in, a global) and both sides run again, up to RUNS times (400).
#
# DT_STEADY=1 gives every stand-in one fixed answer, so that a different order of calls is not reported.
#
# Needs build/blocks.bin (code_blocks.py EXE build/blocks.bin) and build/dt/all.tsv (difftest.py run EXE LIST all).
# Result: build/cov/NAME.cov with address, blocks, blocks that ran before and after the search, extra runs, offsets of
# the blocks that never ran, and the differences found by the search, separated by " | ":
#   mem|pop|one|eax DETAIL [step N kind:at:size=value ...]      kind 0 memory, 1 argument, 2 stand-in, 3 global
# "null-" in front: one side went through a null pointer. Most differences are habits of the two compilers, see
# effectmatch/README.md.
import glob, os, runpy, shutil, sys

if __name__ == '__main__':
    exe, wanted, name = sys.argv[1:4]
    os.environ.update(DT_WILD='1', DT_COVER=os.path.abspath('build/blocks.bin'), DT_FIND=sys.argv[4] if len(sys.argv) > 4 else '400')
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, here)
    import difftest
    difftest.OUT = 'build/cov/'
    os.makedirs(difftest.OUT, exist_ok=True)
    shutil.copy('build/dt/all.tsv', difftest.OUT + 'all.tsv')
    for f in glob.glob('build/cov/%s_*.cov' % name):
        os.remove(f)
    sys.argv = ['difftest_calls.py', exe, wanted, name, 'all']
    runpy.run_path(os.path.join(here, 'difftest_calls.py'), run_name='__main__')
    rows = {}
    for f in sorted(glob.glob('build/cov/%s_*.cov' % name)):
        for line in open(f):
            r = line.rstrip('\n').split('\t')
            if r[0] not in rows or int(r[3]) > int(rows[r[0]][3]):          # a part that was started again repeats some
                rows[r[0]] = r
    with open('build/cov/%s.cov' % name, 'w') as out:
        for v in sorted(rows):
            out.write('\t'.join(rows[v]) + '\n')
    n = [sum(int(r[k]) for r in rows.values()) for k in range(1, 5)]
    print('%d functions, %d blocks, %d ran before, %d after %d runs, %d functions with differences' % (len(rows), *n, sum(bool(r[6].strip()) for r in rows.values())))
