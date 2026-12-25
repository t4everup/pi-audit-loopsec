#!/bin/sh
# Launch Pi with audit runtime files under the directory from which Pi was started.
set -eu

pi_node=${PI_LOOPSEC_NODE_BIN:-/home/ubuntu/a_tools/node/node-v24.15.0-linux-x64/bin/node}
pi_entry=${PI_LOOPSEC_ENTRY:-/usr/local/bin/pi}

# Package and account management are not audit runs; keep their normal storage.
case "${1:-}" in
  install|remove|uninstall|update|list|config|auth|mcp)
    exec "$pi_node" "$pi_entry" "$@"
    ;;
esac

audit_root=${PI_LOOPSEC_PROJECT_ROOT:-$(pwd -P)}
audit_root=$(cd "$audit_root" && pwd -P)
runtime_root=$audit_root/.pi-loopsec/runtime
mkdir -p "$runtime_root/tmp" "$runtime_root/subagents" "$runtime_root/worktrees"

export PI_LOOPSEC_PROJECT_ROOT=$audit_root
export PI_SUBAGENTS_TEMP_ROOT=$runtime_root/subagents
export PI_SUBAGENTS_WORKTREE_DIR=$runtime_root/worktrees
export TMPDIR=$runtime_root/tmp

exec "$pi_node" "$pi_entry" "$@"
