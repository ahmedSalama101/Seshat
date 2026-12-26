// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Does the guard run what the page says? (README walkthrough, finding 2)
 *
 * `scripts/verify-readme.mjs` ran commands it had written itself, so the page could say anything: changing
 * `--status-list-url` to `--status-list-URLTYPO` in README.md left the guard green, because the guard's own argv
 * still had the flag that works. A guard that does not read the page is a guard of the guard.
 *
 * The check is **equality**, not containment: the page is split into the commands it prints, and each command the
 * guard ran has to be one of them, word for word. Containment was the first form and it was too weak - a page that
 * printed the guard's command plus `--bogus-flag-that-fails` still "contained" it, so the page documented a command
 * that fails while the guard ran a different one and stayed green.
 *
 * Two normalizations are about layout, not content: a `\` line continuation and the indentation around it are one
 * space, and a path the guard resolved against the repository root is compared as the page writes it. One
 * substitution is named where the guard calls it: its loopback port for the page's 8080, so it can run beside
 * anything else on a machine.
 *
 * What this does not do is run the page's blocks in order: the guard still owns the order and the assertions, and
 * this checks that the words it types are the page's words.
 */

/** A page's text with `\`-continuations and indentation collapsed, so a command written over five lines is one line. */
export function normalizeCommandLine(text: string): string {
  return text
    .replace(/\\\r?\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** The prefix a page command starts with when it runs the CLI, which the guard's argv does not carry. */
const CLI_PREFIX = "node dist/src/cli.js ";

/**
 * Every command the page prints, one entry each.
 *
 * Fenced blocks tagged `bash` hold commands; a block with no tag holds output. Inside a block, a blank line starts
 * the next command, and a `\` continuation keeps one command on one line. A command that starts with the CLI prefix
 * is stored without it, so it compares with the guard's argv; anything else (`npm run …`, `jq …`, `docker …`) is
 * stored as written and simply never matches a guard command.
 */
export function readmeCommands(markdown: string): string[] {
  const commands: string[] = [];
  const blocks = markdown.matchAll(/```bash\r?\n([\s\S]*?)```/g);
  for (const block of blocks) {
    const body = block[1] ?? "";
    for (const chunk of body.split(/\r?\n\s*\r?\n/)) {
      const command = normalizeCommandLine(chunk);
      if (command.length === 0) continue;
      commands.push(command.startsWith(CLI_PREFIX) ? command.slice(CLI_PREFIX.length) : command);
    }
  }
  return commands;
}

/**
 * One command, as a reader would type it.
 *
 * `repoRoot` is stripped from every argument: the guard runs in a temporary directory and passes absolute paths
 * where the page writes them relative to the repository, and a difference in prefix is not a difference in the
 * command. `substitutions` does the same for a value the guard cannot take from the page.
 */
export function commandAsTyped(argv: string[], repoRoot?: string, substitutions: Record<string, string> = {}): string {
  const prefix = repoRoot === undefined ? null : repoRoot.replace(/\/+$/, "");
  const parts = argv.map((arg) => {
    const relative = prefix !== null && arg.startsWith(`${prefix}/`) ? arg.slice(prefix.length + 1) : arg;
    return substitutions[relative] ?? relative;
  });
  return normalizeCommandLine(parts.join(" "));
}

/**
 * The commands the guard ran that the page does not print, exactly.
 *
 * An empty answer is the only pass. A non-empty one names each command, so the report says which word moved rather
 * than that "the README changed".
 */
export function commandsMissingFromReadme(
  markdown: string,
  commands: string[][],
  repoRoot?: string,
  substitutions: Record<string, string> = {},
): string[][] {
  const printed = new Set(readmeCommands(markdown));
  return commands.filter((argv) => {
    const typed = commandAsTyped(argv, repoRoot, substitutions);
    return typed.length > 0 && !printed.has(typed);
  });
}

