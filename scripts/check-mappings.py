#!/usr/bin/env python3
"""Checks posture rule mappings against an mSCP checkout (github.com/usnistgov/macos_security).

    git clone --depth 1 --branch tahoe https://github.com/usnistgov/macos_security.git /tmp/mscp
    python3 -I scripts/check-mappings.py /tmp/mscp [rules/posture/*.yaml]

For every rule with `mappings.mscp`, each mSCP ID must exist, and `cis` / `nist800-53r5` must equal what those mSCP
rules cite. Prints each difference and exits 1 if there are any. Needs PyYAML.
"""
import glob
import os
import sys

import yaml


def mscp_index(root):
    index = {}
    for path in glob.glob(os.path.join(root, "rules", "**", "*.yaml"), recursive=True):
        with open(path) as f:
            rule = yaml.safe_load(f) or {}
        if "id" in rule:
            index[rule["id"]] = rule
    return index


def expected(index, ids):
    cis, nist = [], []
    for i in ids:
        refs = index[i].get("references") or {}
        for c in (refs.get("cis") or {}).get("benchmark") or []:
            section = str(c).split(" ")[0]
            if section != "N/A" and section not in cis:
                cis.append(section)
        for n in refs.get("800-53r5") or []:
            if n != "N/A" and n not in nist:
                nist.append(n)
    return ", ".join(cis) or None, ", ".join(nist) or None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    index = mscp_index(sys.argv[1])
    if not index:
        print(f"no mSCP rules under {sys.argv[1]}/rules")
        return 2
    # By default the repository's own posture packs, wherever the script is run from.
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packs = sys.argv[2:] or sorted(glob.glob(os.path.join(repo, "rules", "posture", "*.yaml")))
    if not packs:
        print("no rule packs to check")
        return 2
    missing = [p for p in packs if not os.path.isfile(p)]
    if missing:
        print(f"no such rule pack: {', '.join(missing)}")
        return 2
    problems = checked = 0
    for pack in packs:
        with open(pack) as f:
            rules = (yaml.safe_load(f) or {}).get("rules") or []
        for rule in rules:
            mappings = rule.get("mappings") or {}
            if "mscp" not in mappings:
                continue
            checked += 1
            ids = [i.strip() for i in str(mappings["mscp"]).split(",")]
            missing = [i for i in ids if i not in index]
            if missing:
                print(f"{rule['id']}: not in this mSCP: {', '.join(missing)}")
                problems += 1
                continue
            cis, nist = expected(index, ids)
            for key, want in (("cis", cis), ("nist800-53r5", nist)):
                have = mappings.get(key)
                if have != want:
                    print(f"{rule['id']}: {key} is {have!r}, mSCP says {want!r}")
                    problems += 1
    print(f"{checked} mapped rule(s) checked against {len(index)} mSCP rules: {problems} difference(s)")
    if checked == 0:
        print("nothing was checked: no rule in those packs has an mscp mapping")
        return 2
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
