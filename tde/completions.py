"""Dynamic shell completion script generator for Bash, Zsh, Fish, and PowerShell."""

from __future__ import annotations

import os
from typing import Dict, List, Sequence

from tde.codecs import available_formats
from tde.compression import COMPRESS_ALGOS
from tde.hashing import available_hash_algos
from tde.strings import ESCAPE_TYPES, UUID_VERSIONS
from tde.ui import TdeError


SHELLS = ("bash", "zsh", "fish", "powershell")


COMMAND_DESCRIPTIONS: Dict[str, str] = {
    "encode": "Encode input data into a target format",
    "decode": "Decode encoded data (supports -f auto)",
    "hash": "Generate or verify cryptographic digests and HMACs",
    "jwt": "Decode and inspect JSON Web Tokens",
    "escape": "Escape strings (url, html, xml, json, unicode, c, regex, shell)",
    "unescape": "Unescape encoded strings",
    "uuid": "Generate or inspect UUIDs (v1, v3, v4, v5, v7)",
    "time": "Convert Unix epochs, ISO-8601, and human timestamps",
    "detect": "Auto-detect encoding, hash, or file format",
    "repl": "Start interactive TDE REPL session",
    "genpass": "Generate cryptographically secure passwords, passphrases, or tokens",
    "compress": "Compress data using gzip, zlib, deflate, bz2, or lzma",
    "decompress": "Decompress compressed streams safely",
    "chain": "Execute a multi-step transform pipeline",
    "inspect": "Inspect entropy, magic bytes, charset, and hex dump",
    "diff": "Compare text, binary hex, JSON structures, or hashes",
    "bench": "Benchmark encoding, hashing, and compression throughput",
    "protect": "Redact, HMAC-seal, or lock/unlock .env and JSON config files",
    "alias": "Manage reusable command/chain aliases",
    "plugin": "Manage trusted TDE plugins",
    "completions": "Generate shell completion scripts",
}


def generate_completion(shell: str, *, aliases: Sequence[str] = ()) -> str:
    """Generate a shell completion script from live TDE metadata."""
    kind = shell.lower()
    if kind not in SHELLS:
        raise TdeError(f"Unsupported shell '{shell}'. Choose from: {', '.join(SHELLS)}")

    commands = list(COMMAND_DESCRIPTIONS.keys()) + [a for a in aliases if a not in COMMAND_DESCRIPTIONS]
    formats = list(available_formats()) + ["auto"]
    algos = list(available_hash_algos())
    esc_types = list(ESCAPE_TYPES)
    comp_algos = list(COMPRESS_ALGOS)
    uuid_vers = list(UUID_VERSIONS)

    if kind == "bash":
        return _render_bash(commands, formats, algos, esc_types, comp_algos, uuid_vers)
    if kind == "zsh":
        return _render_zsh(commands, formats, algos, esc_types, comp_algos, uuid_vers, aliases)
    if kind == "fish":
        return _render_fish(commands, formats, algos, esc_types, comp_algos, uuid_vers, aliases)
    return _render_powershell(commands, formats, algos, esc_types, comp_algos, uuid_vers)


def _render_bash(
    commands: List[str],
    formats: List[str],
    algos: List[str],
    esc_types: List[str],
    comp_algos: List[str],
    uuid_vers: List[str],
) -> str:
    cmds_str = " ".join(commands)
    fmts_str = " ".join(formats)
    algos_str = " ".join(algos)
    esc_str = " ".join(esc_types)
    comp_str = " ".join(comp_algos)
    uuid_str = " ".join(uuid_vers)

    return f"""# Bash completion for TDE (generated dynamically)
_tde_completions() {{
    local cur prev cmd
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    cmd="${{COMP_WORDS[1]}}"

    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{cmds_str} --help --version" -- "${{cur}}") )
        return 0
    fi

    case "${{prev}}" in
        -f|--format)
            COMPREPLY=( $(compgen -W "{fmts_str}" -- "${{cur}}") )
            return 0
            ;;
        -a|--algo)
            if [[ "${{cmd}}" == "compress" || "${{cmd}}" == "decompress" ]]; then
                COMPREPLY=( $(compgen -W "auto {comp_str}" -- "${{cur}}") )
            else
                COMPREPLY=( $(compgen -W "{algos_str}" -- "${{cur}}") )
            fi
            return 0
            ;;
        -t|--type)
            COMPREPLY=( $(compgen -W "{esc_str}" -- "${{cur}}") )
            return 0
            ;;
        -V|--ver)
            COMPREPLY=( $(compgen -W "{uuid_str}" -- "${{cur}}") )
            return 0
            ;;
        -i|--input|-o|--output)
            COMPREPLY=( $(compgen -f -- "${{cur}}") )
            return 0
            ;;
    esac

    case "${{cmd}}" in
        encode|decode)
            COMPREPLY=( $(compgen -W "-i --input -o --output -f --format --url --strict --ignore-garbage -C --copy -P --paste -r --recursive --batch --lines --json" -- "${{cur}}") )
            ;;
        hash)
            COMPREPLY=( $(compgen -W "-i --input -o --output -a --algo --hmac --all --check -r --recursive --manifest --verify -C --copy -P --paste --json" -- "${{cur}}") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell --install" -- "${{cur}}") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "-i --input -o --output -C --copy -P --paste --json -h --help" -- "${{cur}}") )
            ;;
    esac
}}

complete -F _tde_completions tde
"""


def _render_zsh(
    commands: List[str],
    formats: List[str],
    algos: List[str],
    esc_types: List[str],
    comp_algos: List[str],
    uuid_vers: List[str],
    aliases: Sequence[str],
) -> str:
    cmd_entries = []
    for c in commands:
        desc = COMMAND_DESCRIPTIONS.get(c, "User alias" if c in aliases else "Command")
        cmd_entries.append(f"        '{c}:{desc}'")
    cmd_block = "\n".join(cmd_entries)
    return f"""#compdef tde
# Zsh completion for TDE (generated dynamically)

_tde() {{
    local -a commands
    commands=(
{cmd_block}
    )

    if (( CURRENT == 2 )); then
        _describe 'command' commands
        return
    fi

    case "$words[2]" in
        encode|decode)
            _arguments \\
                '-i[Input file]:file:_files' '--input[Input file]:file:_files' \\
                '-o[Output file]:file:_files' '--output[Output file]:file:_files' \\
                '-f[Encoding format]:format:({" ".join(formats)})' '--format[Encoding format]:format:({" ".join(formats)})' \\
                '--url[URL-safe Base64]' '--strict[Strict validation]' '--ignore-garbage[Ignore invalid chars]' \\
                '-C[Copy to clipboard]' '--copy[Copy to clipboard]' \\
                '-P[Paste from clipboard]' '--paste[Paste from clipboard]' \\
                '-r[Recursive directory]' '--recursive[Recursive directory]'
            ;;
        hash)
            _arguments \\
                '-i[Input file]:file:_files' '--input[Input file]:file:_files' \\
                '-a[Hash algorithm]:algo:({" ".join(algos)})' '--algo[Hash algorithm]:algo:({" ".join(algos)})' \\
                '--hmac[HMAC secret key]:key:' '--all[Compute all digests]' '--check[Verify expected digest]:digest:'
            ;;
        escape|unescape)
            _arguments '-t[Escape type]:type:({" ".join(esc_types)})' '--type[Escape type]:type:({" ".join(esc_types)})'
            ;;
        uuid)
            _arguments '-V[UUID version]:version:({" ".join(uuid_vers)})' '--ver[UUID version]:version:({" ".join(uuid_vers)})'
            ;;
        compress|decompress)
            _arguments '-a[Compression algorithm]:algo:(auto {" ".join(comp_algos)})' '--algo[Compression algorithm]:algo:(auto {" ".join(comp_algos)})'
            ;;
        completions)
            _arguments '1:shell:(bash zsh fish powershell)' '--install[Install completion script]'
            ;;
        *)
            _files
            ;;
    esac
}}

_tde "$@"
"""


def _render_fish(
    commands: List[str],
    formats: List[str],
    algos: List[str],
    esc_types: List[str],
    comp_algos: List[str],
    uuid_vers: List[str],
    aliases: Sequence[str],
) -> str:
    lines = ["# Fish completion for TDE (generated dynamically)", "complete -c tde -e"]
    for c in commands:
        desc = COMMAND_DESCRIPTIONS.get(c, "User alias" if c in aliases else "Command")
        lines.append(f"complete -c tde -n '__fish_use_subcommand' -a '{c}' -d '{desc}'")

    fmts = " ".join(formats)
    lines.append(f"complete -c tde -n '__fish_seen_subcommand_from encode decode' -s f -l format -xa '{fmts}'")
    lines.append(f"complete -c tde -n '__fish_seen_subcommand_from hash' -s a -l algo -xa '{' '.join(algos)}'")
    lines.append(f"complete -c tde -n '__fish_seen_subcommand_from escape unescape' -s t -l type -xa '{' '.join(esc_types)}'")
    lines.append(f"complete -c tde -n '__fish_seen_subcommand_from compress decompress' -s a -l algo -xa 'auto {' '.join(comp_algos)}'")
    lines.append(f"complete -c tde -n '__fish_seen_subcommand_from uuid' -s V -l ver -xa '{' '.join(uuid_vers)}'")
    lines.append("complete -c tde -n '__fish_seen_subcommand_from completions' -xa 'bash zsh fish powershell'")
    lines.append("complete -c tde -s i -l input -r -F")
    lines.append("complete -c tde -s o -l output -r -F")
    lines.append("complete -c tde -s C -l copy -d 'Copy output to clipboard'")
    lines.append("complete -c tde -s P -l paste -d 'Read input from clipboard'")
    return "\n".join(lines) + "\n"


def _render_powershell(
    commands: List[str],
    formats: List[str],
    algos: List[str],
    esc_types: List[str],
    comp_algos: List[str],
    uuid_vers: List[str],
) -> str:
    def _ps_list(items: Sequence[str]) -> str:
        return ", ".join(f"'{i}'" for i in items)

    return f"""# PowerShell completion for TDE (generated dynamically)
Register-ArgumentCompleter -Native -CommandName tde -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)

    $tokens = $commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }}
    $commands = @({_ps_list(commands)})
    $formats = @({_ps_list(formats)})
    $algos = @({_ps_list(algos)})
    $escapeTypes = @({_ps_list(esc_types)})
    $compAlgos = @({_ps_list(['auto'] + comp_algos)})
    $uuidVers = @({_ps_list(uuid_vers)})
    $shells = @('bash', 'zsh', 'fish', 'powershell')

    if ($tokens.Count -le 2 -and $wordToComplete -eq ($tokens | Select-Object -Last 1)) {{
        return $commands | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }}
    }}

    $prev = if ($tokens.Count -ge 2) {{ $tokens[$tokens.Count - 2] }} else {{ '' }}
    $cmd = if ($tokens.Count -ge 2) {{ $tokens[1] }} else {{ '' }}

    $candidates = @()
    if ($prev -in @('-f', '--format')) {{
        $candidates = $formats
    }} elseif ($prev -in @('-a', '--algo')) {{
        $candidates = if ($cmd -in @('compress', 'decompress')) {{ $compAlgos }} else {{ $algos }}
    }} elseif ($prev -in @('-t', '--type')) {{
        $candidates = $escapeTypes
    }} elseif ($prev -in @('-V', '--ver')) {{
        $candidates = $uuidVers
    }} elseif ($cmd -eq 'completions') {{
        $candidates = $shells + @('--install')
    }} else {{
        $candidates = @('-i', '--input', '-o', '--output', '-C', '--copy', '-P', '--paste', '--json', '-h', '--help')
    }}

    $candidates | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}
"""


def default_completion_install_path(shell: str) -> str:
    """Return the conventional user completion path for *shell*."""
    kind = shell.lower()
    home = os.path.expanduser("~")
    if kind == "bash":
        return os.path.join(home, ".local", "share", "bash-completion", "completions", "tde")
    if kind == "zsh":
        return os.path.join(home, ".zsh", "completions", "_tde")
    if kind == "fish":
        return os.path.join(home, ".config", "fish", "completions", "tde.fish")
    if kind == "powershell":
        docs = os.path.join(home, "Documents", "PowerShell")
        return os.path.join(docs, "tde-completion.ps1")
    raise TdeError(f"Unsupported shell: {shell}")


def install_completion_script(shell: str, script: str) -> str:
    """Write completion *script* to the user's shell completion path."""
    target = default_completion_install_path(shell)
    parent = os.path.dirname(target)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(script)
    return target
