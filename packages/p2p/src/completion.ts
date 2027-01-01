// Copyright 2026 Ix Infrastructure Inc.
//
// Shell completion scripts for `p2p completion <bash|zsh|fish>`.
//
// The scripts are generated from the commander tree at run time, so a new
// command or flag needs no edit here. Hidden commands (such as `home`) and
// commander's implicit help command are left out. No dependency is added.

import type { Command } from "commander";

export const COMPLETION_SHELLS = ["bash", "zsh", "fish"] as const;
export type CompletionShell = (typeof COMPLETION_SHELLS)[number];

interface CompletionNode {
  path: string;
  commands: string[];
  flags: string[];
}

type HiddenCommand = Command & { _hidden?: boolean };

function isHidden(cmd: Command): boolean {
  const name = cmd.name();
  return Boolean((cmd as HiddenCommand)._hidden) || name === "help" || name.startsWith("_");
}

function flagsOf(cmd: Command, root: boolean): string[] {
  const flags = new Set<string>();
  for (const option of cmd.options) {
    if (option.hidden) continue;
    if (option.short) flags.add(option.short);
    if (option.long) flags.add(option.long);
  }
  flags.add("-h");
  flags.add("--help");
  if (root) {
    flags.add("-V");
    flags.add("--version");
  }
  return [...flags];
}

function treeOf(program: Command): CompletionNode[] {
  const nodes: CompletionNode[] = [];
  const visit = (cmd: Command, path: string) => {
    const children = cmd.commands.filter((child) => !isHidden(child));
    nodes.push({ path, commands: children.map((child) => child.name()), flags: flagsOf(cmd, path === "") });
    for (const child of children) visit(child, path ? `${path} ${child.name()}` : child.name());
  };
  visit(program, "");
  return nodes;
}

function posixQuote(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

function fishQuote(text: string): string {
  return `'${text.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

function bashScript(tree: CompletionNode[]): string {
  const children = tree
    .map((node) => `    ${node.path === "" ? '""' : posixQuote(node.path)}) printf '%s\\n' ${node.commands.map(posixQuote).join(" ") || "''"} ;;`)
    .join("\n");
  const flags = tree
    .map((node) => `    ${node.path === "" ? '""' : posixQuote(node.path)}) printf '%s\\n' ${node.flags.map(posixQuote).join(" ")} ;;`)
    .join("\n");
  return `# bash completion for p2p
# Install: p2p completion bash > ~/.local/share/bash-completion/completions/p2p
_p2p_children() {
  case "$1" in
${children}
    *) : ;;
  esac
}

_p2p_flags() {
  case "$1" in
${flags}
    *) : ;;
  esac
}

_p2p_completions() {
  local cur path word next candidate i
  COMPREPLY=()
  cur="\${COMP_WORDS[COMP_CWORD]}"
  path=""
  for ((i = 1; i < COMP_CWORD; i++)); do
    word="\${COMP_WORDS[i]}"
    case "$word" in
      -*) continue ;;
    esac
    next=""
    for candidate in $(_p2p_children "$path"); do
      if [ "$candidate" = "$word" ]; then
        if [ -n "$path" ]; then next="$path $word"; else next="$word"; fi
        break
      fi
    done
    if [ -n "$next" ]; then path="$next"; fi
  done
  local candidates
  candidates="$(_p2p_children "$path") $(_p2p_flags "$path")"
  COMPREPLY=( $(compgen -W "$candidates" -- "$cur") )
}

complete -F _p2p_completions p2p`;
}

function zshScript(tree: CompletionNode[]): string {
  const children = tree
    .map((node) => {
      const values = node.commands.length ? node.commands.map(posixQuote).join(" ") : "";
      return `    ${node.path === "" ? '""' : posixQuote(node.path)}) reply=(${values}) ;;`;
    })
    .join("\n");
  const flags = tree
    .map((node) => `    ${node.path === "" ? '""' : posixQuote(node.path)}) reply=(${node.flags.map(posixQuote).join(" ")}) ;;`)
    .join("\n");
  return `#compdef p2p
# zsh completion for p2p
# Install: p2p completion zsh > ~/.zfunc/_p2p
#          fpath=(~/.zfunc $fpath); autoload -Uz compinit; compinit
_p2p_children() {
  case "$1" in
${children}
    *) reply=() ;;
  esac
}

_p2p_flags() {
  case "$1" in
${flags}
    *) reply=() ;;
  esac
}

_p2p() {
  local cur path word next candidate i
  local -a reply candidates
  cur="\${words[CURRENT]}"
  path=""
  for (( i = 2; i < CURRENT; i++ )); do
    word="\${words[i]}"
    [[ "$word" == -* ]] && continue
    _p2p_children "$path"
    next=""
    for candidate in "\${reply[@]}"; do
      if [[ "$candidate" == "$word" ]]; then
        if [[ -n "$path" ]]; then next="$path $word"; else next="$word"; fi
        break
      fi
    done
    [[ -n "$next" ]] && path="$next"
  done
  _p2p_children "$path"
  candidates=("\${reply[@]}")
  _p2p_flags "$path"
  candidates+=("\${reply[@]}")
  compadd -- "\${candidates[@]}"
}

if [[ "\${funcstack[1]}" == "_p2p" ]]; then
  _p2p "$@"
else
  compdef _p2p p2p
fi`;
}

function fishScript(tree: CompletionNode[]): string {
  const children = tree
    .map((node) => {
      const values = node.commands.map(fishQuote).join(" ");
      return `    case ${node.path === "" ? "''" : fishQuote(node.path)}\n      printf '%s\\n' ${values || "''"}`;
    })
    .join("\n");
  const flags = tree
    .map((node) => `    case ${node.path === "" ? "''" : fishQuote(node.path)}\n      printf '%s\\n' ${node.flags.map(fishQuote).join(" ")}`)
    .join("\n");
  return `# fish completion for p2p
# Install: p2p completion fish > ~/.config/fish/completions/p2p.fish
function __p2p_children
  switch "$argv[1]"
${children}
    case '*'
  end
end

function __p2p_flags
  switch "$argv[1]"
${flags}
    case '*'
  end
end

function __p2p_complete
  set -l tokens (commandline -opc)
  set -e tokens[1]
  set -l path ''
  for word in $tokens
    string match -q -- '-*' $word; and continue
    set -l next
    for candidate in (__p2p_children "$path")
      if test "$candidate" = "$word"
        if test -n "$path"
          set next "$path $word"
        else
          set next "$word"
        end
        break
      end
    end
    if test -n "$next"
      set path "$next"
    end
  end
  __p2p_children "$path"
  __p2p_flags "$path"
end

complete -c p2p -f -a '(__p2p_complete)'`;
}

/** A completion script for the given shell, or undefined for an unknown shell. */
export function completionScript(program: Command, shell: string): string | undefined {
  const tree = treeOf(program);
  if (shell === "bash") return bashScript(tree);
  if (shell === "zsh") return zshScript(tree);
  if (shell === "fish") return fishScript(tree);
  return undefined;
}
