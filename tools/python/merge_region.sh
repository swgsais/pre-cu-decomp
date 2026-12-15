#!/usr/bin/env bash
# Merge one or more region-review results into the registry.
# Usage: tools/python/merge_region.sh NNN [NNN ...]   (chunk numbers)
# Order: corrections (audit) -> template arguments -> engine names -> STLport/CRT names.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
PY="${PY:-python3}"
W="${REGION_DIR:-$(git -C "$here/../.." config --get pcu.vault)/work/region}"
for n in "$@"; do
  t="$W/region-$n.tsv"
  [[ -s "$t" ]] || { echo "missing $t" >&2; continue; }
  echo "== region $n"
  "$PY" "$here/region_corrections.py" "$t" "$W/region-$n.audit.tsv"
  "$PY" "$here/review_names.py" --audit "$W/region-$n.audit.tsv" --apply
  "$PY" "$here/template_args.py" "$t"
  "$PY" "$here/review_names.py" "$t" --apply
  "$PY" "$here/region_stl.py" "$W/region-stl-$n.tsv" "$t"
  "$PY" "$here/crt_names.py" --kind=stl "$W/region-stl-$n.tsv" --apply
  "$PY" "$here/region_overrides.py" "$t" --apply | tail -1
done
"$PY" "$here/symbols.py" check | tail -1
