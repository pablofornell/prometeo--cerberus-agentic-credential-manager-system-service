#!/usr/bin/env bash
# Run the `just` CI recipes inside a Debian-based build container, such as a Barbecue build node (`dccs_run`, profile
# `tauri`). Installs the tools the image lacks into target/ci-tools, which persists with target/ between jobs.
#
#   bash scripts/node-ci.sh check        every `just check` step; one failure does not stop the others
#   bash scripts/node-ci.sh test         `just test` (Rust unit tests incl. acceptance, then the UI suite)
#   bash scripts/node-ci.sh acceptance   `just acceptance`
#   bash scripts/node-ci.sh build        cargo build --workspace --all-targets
#   bash scripts/node-ci.sh all          build, check, test
#   bash scripts/node-ci.sh clean        cargo clean (e.g. after a node crash left corrupt artifacts)
#
# Needs: the Tauri Linux libraries (see .github/workflows/ci.yml), Node 22, and network for the first tool install.
set -euo pipefail

cd "$(dirname "$0")/.."

# pnpm version used by CI (.github/workflows/ci.yml, pnpm/action-setup).
PNPM_VERSION="${PNPM_VERSION:-12.21.0}"
TOOLS="${CI_TOOLS_DIR:-$PWD/target/ci-tools}"
export PATH="$TOOLS/bin:$PATH" CI=true

# CPUs this container may use. `nproc` reports the host's cores when the limit is a CPU quota (docker --cpus),
# so read the cgroup quota first. Overrides `jobs = 6` in .cargo/config.toml.
cpu_limit() {
  local quota period
  if [ -r /sys/fs/cgroup/cpu.max ] && read -r quota period < /sys/fs/cgroup/cpu.max && [ "$quota" != max ]; then
    echo $(( (quota + period - 1) / period ))
  else
    nproc
  fi
}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(cpu_limit)}"

setup_tools() {
  echo "=== tools (cargo jobs: $CARGO_BUILD_JOBS, tools: $TOOLS)"
  if ! command -v jq > /dev/null; then
    apt-get update -qq && apt-get install -y -qq jq > /dev/null
  fi
  if ! command -v pnpm > /dev/null || [ "$(pnpm --version)" != "$PNPM_VERSION" ]; then
    # Into our own folder: the image can have another pnpm, and npm refuses to replace it.
    npm install --global --silent --prefix "$TOOLS" "pnpm@$PNPM_VERSION"
  fi
  local tool
  for tool in just cargo-deny cargo-audit; do
    command -v "$tool" > /dev/null || cargo install --locked --root "$TOOLS" "$tool"
  done
}

run_check() {
  local recipe start failed=0 results=()
  for recipe in node-check fmt-check clippy deny audit deps-check client-deps-check ui-check; do
    echo "=== just $recipe"
    start=$SECONDS
    if just "$recipe"; then
      results+=("PASS $recipe ($((SECONDS - start))s)")
    else
      results+=("FAIL $recipe ($((SECONDS - start))s)")
      failed=1
    fi
  done
  echo "=== check summary"
  printf '%s\n' "${results[@]}"
  return "$failed"
}

run_build() {
  echo "=== cargo build --workspace --all-targets"
  cargo build --workspace --all-targets
}

run_test() {
  echo "=== just test"
  just test
}

case "${1:-}" in
  check) setup_tools; run_check ;;
  test) setup_tools; run_test ;;
  acceptance) setup_tools; just acceptance ;;
  build) run_build ;;
  all)
    setup_tools
    run_build
    check_status=0
    run_check || check_status=$?
    run_test
    exit "$check_status"
    ;;
  clean)
    # Like `cargo clean`, but keeps the installed tools when they live in target/.
    if [ -d target ]; then
      find "$PWD/target" -mindepth 1 -maxdepth 1 ! -path "$TOOLS" -exec rm -rf {} +
    fi
    ;;
  *)
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
