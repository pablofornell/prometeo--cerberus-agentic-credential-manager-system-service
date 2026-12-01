# Cerberus: agent notes

## Builds and tests

When the `dccs` MCP tools are available (a DCCS build node paired through `.dccs/`), run workspace builds, tests and
checks there instead of on this machine, which has little RAM for parallel Rust builds:

- `dccs_run` with profile `tauri` (the Tauri Linux libraries and Node 22) and the command
  `bash scripts/node-ci.sh <check|test|acceptance|build|all>`. The script sets the cargo job count from the container's
  CPU limit, installs the tools the image lacks, and runs the `just` recipes, so CI and the node run the same steps.
- The node runs commands with `sh`, not bash: put bash syntax in a script, as `scripts/node-ci.sh` does.
- A cold `all` takes about 35 minutes; `target/` persists on the node, so later runs are incremental. Start long runs
  with `wait_secs: 0` and follow them with `dccs_job`.
- If a build fails with corrupt metadata in `target/` (after a node crash), run `bash scripts/node-ci.sh clean` and
  run again.

Without the node, run cargo locally one command at a time, scoped with `-p <crate>` where you can, and run the
workspace-wide `just test` / `just clippy` once at the end.
