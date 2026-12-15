/**
 * Dynamic shell-completion scripts for zsh, bash, fish, PowerShell, Nushell and Elvish.
 *
 * Every script delegates candidate generation to `sbx _complete --index N -- <words...>`, so
 * completions stay in sync with commands, settings, local sandboxes and control-plane profiles
 * automatically whenever sbx updates. All scripts register both `sbx` and `sbxctl`.
 */
import { SUPPORTED_SHELLS, type ShellName } from "./engine.ts"

export { SUPPORTED_SHELLS, type ShellName }

const SHELL_ALIASES: Readonly<Record<string, ShellName>> = {
  zsh: "zsh",
  bash: "bash",
  fish: "fish",
  powershell: "powershell",
  pwsh: "powershell",
  nushell: "nushell",
  nu: "nushell",
  elvish: "elvish",
}

/** Normalize a shell name or alias (e.g. `pwsh` -> `powershell`, `nu` -> `nushell`). */
export const normalizeShell = (raw: string | undefined): ShellName | undefined => {
  if (!raw) return undefined
  return SHELL_ALIASES[raw.trim().toLowerCase()]
}

const zshScript = (): string => `#compdef sbx sbxctl
# sbxctl-completion: zsh

_sbx() {
  local bin="\${words[1]}"
  local -i index=$((CURRENT - 2))
  (( index < 0 )) && index=0

  local out
  out="$("$bin" _complete --index "$index" -- "\${words[@]:1}" 2>/dev/null)" || return 0

  local -a lines
  lines=("\${(@f)out}")
  (( \${#lines[@]} == 0 )) && return 0

  local last="\${lines[-1]}"
  local -i directive=0
  if [[ "$last" == :* ]]; then
    directive=\${last#:}
    if (( \${#lines[@]} > 1 )); then
      lines=("\${lines[@]:0:$(( \${#lines[@]} - 1 ))}")
    else
      lines=()
    fi
  fi

  local -a items=()
  local line val desc escaped
  for line in "\${lines[@]}"; do
    [[ -z "$line" ]] && continue
    if [[ "$line" == *$'\\t'* ]]; then
      val="\${line%%$'\\t'*}"
      desc="\${line#*$'\\t'}"
      escaped="\${val//\\\\/\\\\\\\\}"
      escaped="\${escaped//:/\\\\:}"
      items+=("\${escaped}:\${desc}")
    else
      escaped="\${line//\\\\/\\\\\\\\}"
      escaped="\${escaped//:/\\\\:}"
      items+=("\${escaped}")
    fi
  done

  local -a comp_opts=()
  if (( directive & 1 )); then
    comp_opts+=(-S '')
  fi

  local -i ret=1
  if (( \${#items[@]} > 0 )); then
    if (( \${#comp_opts[@]} > 0 )); then
      _describe -t sbx '' items "\${comp_opts[@]}" && ret=0
    else
      _describe -t sbx '' items && ret=0
    fi
  fi

  if (( directive & 2 )); then
    _files && ret=0
  fi

  return $ret
}

if [[ "\${zsh_eval_context[-1]:-}" == loadautofunc ]]; then
  _sbx "$@"
else
  if ! (( $+functions[compdef] )); then
    autoload -Uz compinit && compinit
  fi
  compdef _sbx sbx sbxctl
fi
`

const bashScript = (): string => `# sbxctl-completion: bash

_sbx_completions() {
  local bin="\${COMP_WORDS[0]}"
  local -a merged=()
  local -i i=1
  local -i n=\${#COMP_WORDS[@]}
  local -i cur_idx=0
  local strip_prefix=""

  # Bash splits COMP_WORDS on characters in COMP_WORDBREAKS (notably '=' and ':').
  # Reassemble logical tokens before calling \`sbx _complete\`, and remember any prefix
  # before the split boundary so COMPREPLY replaces only bash's current fragment.
  while (( i < n )); do
    local w="\${COMP_WORDS[i]}"
    if (( i > 1 )) && [[ "$w" == "=" || "$w" == ":" ]]; then
      local -i last_idx=$(( \${#merged[@]} - 1 ))
      local prev="\${merged[last_idx]}"
      if (( i == COMP_CWORD )); then
        cur_idx=$last_idx
        strip_prefix="$prev"
        merged[last_idx]="\${prev}\${w}"
      elif (( i + 1 < n )); then
        local next="\${COMP_WORDS[i + 1]}"
        merged[last_idx]="\${prev}\${w}\${next}"
        if (( i + 1 == COMP_CWORD )); then
          cur_idx=$last_idx
          strip_prefix="\${prev}\${w}"
        fi
        i=$(( i + 1 ))
      else
        merged[last_idx]="\${prev}\${w}"
      fi
    else
      if (( i == COMP_CWORD )); then
        cur_idx=\${#merged[@]}
        strip_prefix=""
      fi
      merged+=("$w")
    fi
    i=$(( i + 1 ))
  done

  if (( COMP_CWORD >= n )); then
    cur_idx=\${#merged[@]}
    merged+=("")
    strip_prefix=""
  fi

  local out
  out="$("$bin" _complete --no-descriptions --index "$cur_idx" -- "\${merged[@]}" 2>/dev/null)" || return 0

  local -a raw_lines=()
  local line
  while IFS= read -r line; do
    raw_lines+=("$line")
  done <<< "$out"

  local -i count=\${#raw_lines[@]}
  (( count == 0 )) && return 0

  local last="\${raw_lines[count - 1]}"
  local -i directive=0
  if [[ "$last" == :* ]]; then
    directive="\${last#:}"
    count=$(( count - 1 ))
  fi

  COMPREPLY=()
  local -i j=0
  while (( j < count )); do
    line="\${raw_lines[j]}"
    if [[ -n "$line" ]]; then
      if [[ -n "$strip_prefix" ]]; then
        if [[ "$line" == "\${strip_prefix}"* ]]; then
          COMPREPLY+=("\${line#"\$strip_prefix"}")
        fi
      else
        COMPREPLY+=("$line")
      fi
    fi
    j=$(( j + 1 ))
  done

  if type compopt >/dev/null 2>&1; then
    if (( directive & 1 )); then
      compopt -o nospace 2>/dev/null
    fi
    if (( directive & 2 )); then
      compopt -o default 2>/dev/null
    fi
  elif (( directive & 2 )); then
    local file_match
    while IFS= read -r file_match; do
      COMPREPLY+=("$file_match")
    done < <(compgen -f -- "\${COMP_WORDS[COMP_CWORD]}")
  fi
}

complete -F _sbx_completions sbx
complete -F _sbx_completions sbxctl
`

const fishScript = (): string => `# sbxctl-completion: fish

function __sbx_complete
  set -l tokens (commandline -opc)
  set -l cur (commandline -ct)
  test (count $tokens) -ge 1; or return
  set -l bin $tokens[1]
  set -l args
  if test (count $tokens) -ge 2
    set args $tokens[2..-1]
  end
  set -l index (count $args)

  set -l lines ($bin _complete --index $index -- $args $cur 2>/dev/null)
  test (count $lines) -ge 1; or return

  set -l last $lines[-1]
  set -l directive 0
  if string match -q ':*' -- $last
    set directive (string sub -s 2 -- $last)
    if test (count $lines) -gt 1
      set lines $lines[1..-2]
    else
      set lines
    end
  end

  for line in $lines
    if test -n "$line"
      printf '%s\\n' "$line"
    end
  end

  if test (math "bitand($directive, 2)") -ne 0
    __fish_complete_path "$cur"
  end
end

complete -c sbx -e
complete -c sbxctl -e
complete -c sbx -f -a "(__sbx_complete)"
complete -c sbxctl -f -a "(__sbx_complete)"
`

const powershellScript = (): string => `# sbxctl-completion: powershell

$__sbxCompleter = {
  param($wordToComplete, $commandAst, $cursorPosition)

  $elements = @($commandAst.CommandElements)
  if ($elements.Count -lt 1) { return }
  $bin = $elements[0].Extent.Text

  $argsList = [System.Collections.Generic.List[string]]::new()
  for ($i = 1; $i -lt $elements.Count; $i++) {
    $el = $elements[$i]
    $val = if ($el.PSObject.Properties.Match('Value').Count -gt 0 -and $null -ne $el.Value) { [string]$el.Value } else { $el.Extent.Text }
    $argsList.Add($val)
  }

  $index = $argsList.Count - 1
  if ([string]::IsNullOrEmpty($wordToComplete)) {
    $argsList.Add('')
    $index = $argsList.Count - 1
  }

  $raw = & $bin _complete --index $index -- @argsList 2>$null
  if (-not $raw) { return }
  $lines = @($raw)
  $directive = 0
  if ($lines.Count -gt 0 -and $lines[-1].StartsWith(':')) {
    [void][int]::TryParse($lines[-1].Substring(1), [ref]$directive)
    if ($lines.Count -gt 1) {
      $lines = $lines[0..($lines.Count - 2)]
    } else {
      $lines = @()
    }
  }

  foreach ($line in $lines) {
    if ([string]::IsNullOrEmpty($line)) { continue }
    $parts = $line -split "\`t", 2
    $val = $parts[0]
    $tip = if ($parts.Count -gt 1 -and $parts[1]) { $parts[1] } else { $val }
    [System.Management.Automation.CompletionResult]::new($val, $val, 'ParameterValue', $tip)
  }
}

Register-ArgumentCompleter -Native -CommandName @('sbx', 'sbxctl') -ScriptBlock $__sbxCompleter
`

const nushellScript = (): string => `# sbxctl-completion: nushell

let __sbx_prev_completer = ($env.config?.completions?.external?.completer? | default null)

let __sbx_completer = {|spans: list<string>|
  let cmd = ($spans | first | default "")
  if ($cmd == "sbx" or $cmd == "sbxctl") {
    let rest = ($spans | skip 1)
    let index = ([0 (($rest | length) - 1)] | math max)
    let raw = (try { ^$cmd _complete --index ($index | into string) -- ...$rest | complete } catch { { exit_code: 1, stdout: "" } })
    if $raw.exit_code != 0 {
      return []
    }
    let lines = ($raw.stdout | lines | where { |l| ($l | str length) > 0 })
    let body = if (($lines | length) > 0 and (($lines | last) | str starts-with ":")) {
      $lines | drop 1
    } else {
      $lines
    }
    $body | each { |line|
      let parts = ($line | split row "\\t")
      if ($parts | length) > 1 {
        { value: ($parts | get 0), description: ($parts | get 1) }
      } else {
        { value: ($parts | get 0) }
      }
    }
  } else if ($__sbx_prev_completer != null) {
    do $__sbx_prev_completer $spans
  } else {
    null
  }
}

$env.config = ($env.config | upsert completions.external.enable true | upsert completions.external.completer $__sbx_completer)
`

const elvishScript = (): string => `# sbxctl-completion: elvish

use str

fn __sbx_complete {|@args|
  var bin = $args[0]
  var rest = $args[1..]
  var idx = (- (count $rest) 1)
  if (< $idx 0) { set idx = 0 }

  var lines = []
  try {
    set lines = [((external $bin) _complete --index (to-string $idx) -- $@rest 2>/dev/null)]
  } catch {
    return
  }
  if (== (count $lines) 0) { return }

  var directive = 0
  var last = $lines[-1]
  if (str:has-prefix $last ':') {
    try { set directive = (num $last[1..]) } catch { set directive = 0 }
    set lines = $lines[..-1]
  }

  var suffix = ' '
  if (!= (% $directive 2) 0) { set suffix = '' }

  for line $lines {
    if (eq $line '') { continue }
    var parts = [(str:split &max=2 "\\t" $line)]
    var val = $parts[0]
    if (> (count $parts) 1) {
      edit:complex-candidate $val &display=$val'  ('$parts[1]')' &code-suffix=$suffix
    } else {
      edit:complex-candidate $val &code-suffix=$suffix
    }
  }

  if (or (== $directive 2) (== $directive 3) (== $directive 6) (== $directive 7)) {
    var seed = ''
    if (> (count $rest) 0) { set seed = $rest[-1] }
    edit:complete-filename $seed
  }
}

set edit:completion:arg-completer[sbx] = $__sbx_complete~
set edit:completion:arg-completer[sbxctl] = $__sbx_complete~
`

/** Return the completion script for `shell`. */
export const completionScript = (shell: ShellName): string => {
  switch (shell) {
    case "zsh":
      return zshScript()
    case "bash":
      return bashScript()
    case "fish":
      return fishScript()
    case "powershell":
      return powershellScript()
    case "nushell":
      return nushellScript()
    case "elvish":
      return elvishScript()
  }
}
