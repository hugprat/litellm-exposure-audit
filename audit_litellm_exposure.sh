#!/usr/bin/env bash
set -u

VULN_VERSIONS=("1.82.7" "1.82.8")
SEARCH_ROOT="${1:-$HOME}"
ONLY_RUNNING_CONTAINERS="${ONLY_RUNNING_CONTAINERS:-1}"

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

is_vulnerable_version() {
  local v="${1:-}"
  for bad in "${VULN_VERSIONS[@]}"; do
    if [[ "$v" == "$bad" ]]; then
      return 0
    fi
  done
  return 1
}

print_header() {
  echo "LiteLLM exposure audit"
  echo "Target vulnerable versions: ${VULN_VERSIONS[*]}"
  echo "Search root: $SEARCH_ROOT"
  echo
}

print_result() {
  printf "%-10s | %-45s | %-10s | %-10s | %s\n" "$1" "$2" "$3" "$4" "$5"
}

audit_host_python() {
  local py show_out version
  local pythons=()
  has_cmd python3 && pythons+=("python3")
  has_cmd python && pythons+=("python")

  if [[ "${#pythons[@]}" -eq 0 ]]; then
    print_result "host" "system-python" "-" "skip" "No python interpreter found"
    return
  fi

  for py in "${pythons[@]}"; do
    show_out="$("$py" -m pip show litellm 2>/dev/null || true)"
    version="$(printf "%s\n" "$show_out" | awk -F': ' '$1=="Version"{print $2; exit}')"
    if [[ -z "$version" ]]; then
      print_result "host" "$py" "-" "ok" "litellm not installed"
    elif is_vulnerable_version "$version"; then
      print_result "host" "$py" "$version" "ALERT" "Compromised version detected"
    else
      print_result "host" "$py" "$version" "ok" "Installed but not in compromised range"
    fi
  done
}

audit_venvs() {
  local venv_python show_out version name
  local found_any=0
  declare -A seen_venvs=()

  while IFS= read -r venv_python; do
    found_any=1
    name="$(dirname "$(dirname "$venv_python")")"
    if [[ -n "${seen_venvs[$name]:-}" ]]; then
      continue
    fi
    seen_venvs[$name]=1
    show_out="$("$venv_python" -m pip show litellm 2>/dev/null || true)"
    version="$(printf "%s\n" "$show_out" | awk -F': ' '$1=="Version"{print $2; exit}')"

    if [[ -z "$version" ]]; then
      print_result "venv" "$name" "-" "ok" "litellm not installed"
    elif is_vulnerable_version "$version"; then
      print_result "venv" "$name" "$version" "ALERT" "Compromised version detected"
    else
      print_result "venv" "$name" "$version" "ok" "Installed but not in compromised range"
    fi
  done < <(
    {
      find "$SEARCH_ROOT" -type f -path "*/bin/python" 2>/dev/null
      find "$SEARCH_ROOT" -type f -path "*/bin/python3" 2>/dev/null
      find "$SEARCH_ROOT" -type l -path "*/bin/python" 2>/dev/null
      find "$SEARCH_ROOT" -type l -path "*/bin/python3" 2>/dev/null
    } | sort -u
  )

  if [[ "$found_any" -eq 0 ]]; then
    print_result "venv" "-" "-" "skip" "No virtual environments found under root"
  fi
}

audit_docker_containers() {
  if ! has_cmd docker; then
    print_result "docker" "-" "-" "skip" "docker command not available"
    return
  fi

  local ids_cmd="docker ps -q"
  [[ "$ONLY_RUNNING_CONTAINERS" != "1" ]] && ids_cmd="docker ps -aq"

  local container_ids
  container_ids="$($ids_cmd 2>/dev/null || true)"
  if [[ -z "$container_ids" ]]; then
    print_result "docker" "-" "-" "skip" "No containers found"
    return
  fi

  local cid cname running show_out version
  while IFS= read -r cid; do
    [[ -z "$cid" ]] && continue
    cname="$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's#^/##')"
    running="$(docker inspect --format '{{.State.Running}}' "$cid" 2>/dev/null || echo "false")"

    if [[ "$running" != "true" ]]; then
      print_result "docker" "$cname" "-" "skip" "Container stopped (start to inspect packages)"
      continue
    fi

    show_out="$(docker exec "$cid" sh -lc 'python3 -m pip show litellm 2>/dev/null || python -m pip show litellm 2>/dev/null || pip show litellm 2>/dev/null || true' 2>/dev/null || true)"
    version="$(printf "%s\n" "$show_out" | awk -F': ' '$1=="Version"{print $2; exit}')"

    if [[ -z "$version" ]]; then
      print_result "docker" "$cname" "-" "ok" "litellm not installed (or no pip/python)"
    elif is_vulnerable_version "$version"; then
      print_result "docker" "$cname" "$version" "ALERT" "Compromised version detected"
    else
      print_result "docker" "$cname" "$version" "ok" "Installed but not in compromised range"
    fi
  done <<< "$container_ids"
}

main() {
  print_header
  printf "%-10s | %-45s | %-10s | %-10s | %s\n" "TYPE" "TARGET" "VERSION" "STATUS" "DETAILS"
  printf -- "---------------------------------------------------------------------------------------------------------------------\n"

  audit_host_python
  audit_venvs
  audit_docker_containers

  echo
  echo "Legend: ALERT=requires immediate incident response (isolate, rotate secrets, investigate persistence/network)."
}

main "$@"
