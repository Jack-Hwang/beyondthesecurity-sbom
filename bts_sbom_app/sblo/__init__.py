"""SBLO - the build-based SBOM subsystem (Understand REA 7-round port, 2026-11-29).

graph.py     the dependency engine (SCC / condensation / layers / reachability, und_lib contract reimplemented)
schema.sql   the SQLite store (deliberately NOT the proprietary .und format)
db.py        the store API (Understand-named: open / files / ents / lookup / metrics) + scan + risk
provenance.py  the git lane (authors / hashes / dates / line-age, und_lib git_util contract)
toolchain.py the cfg grammar (the 77 shipped cfgs' shape: Compiler: / Ignore: / Asm: / Extension:)
buildspy.py  the build watch (compiler wrapper -> what the build REALLY compiled)
rules.py     the policy engine (folder-packaged rules, 9-function contract, SBLO_Violation markers)
sblo_cli.py  create / scan / gen / diff / check / export
"""
