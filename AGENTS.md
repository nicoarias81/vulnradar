# Repository scope and publication

This repository contains VulnRadar only. Keep work for other projects in their
own directories/repositories. Temporary captures, audit evidence, reports and
archives belong in ignored local data/output directories, never in source commits.

Stage explicit paths for the requested change. Before committing or pushing,
inspect `git diff --cached --name-status` and the staged content. Do not include
`tmp/`, `output/`, environment files, credentials or unrelated project artifacts.
Do not assume `.dockerignore` prevents Git from publishing a file.
