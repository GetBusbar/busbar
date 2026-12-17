# Sourced by boot.sh (and its test, transport-http/tests/conformance_ports.rs): defines free_port only.
#
# free_port: a loopback port in 20000-29999 nothing accepts on, never one this run already handed out ($W/ports), so
# two draws taken before anything binds (boot_subject's listener and admin ports) can never be the same port
# (BUSBAR-9007, transport-http pipeline 76349 job 318635). Bash 3.2 compatible (the red-proof runner's /bin/bash).
free_port() {
  local p
  while :; do
    p=$(shuf -i 20000-29999 -n 1)
    grep -qx "$p" "$W/ports" 2>/dev/null && continue
    (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && continue
    echo "$p" >> "$W/ports"; echo "$p"; return
  done
}
