// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Does the guard run what the page says? (README walkthrough, finding 2)
 *
 * `scripts/verify-readme.mjs` ran commands it had written itself, so the page could say anything: changing
 * `--status-list-url` to `--status-list-URLTYPO` in README.md left the guard green, because the guard's own argv
 * still had the flag that works. A guard that does not read the page is a guard of the guard.
 *
 * So every command the guard runs has to appear in README.md as written. The comparison is literal after two
 * normalizations that are about layout and not about content: a `\` line continuation and the indentation around it
 * are one space, and a path the guard resolved against the repository root is compared as the page writes it.
 *
 * What this does not do is read the page and run it: the guard still owns the order and the assertions, and this
 * checks that the words it types are the page's words. Running the fenced blocks themselves is the stronger form,
 * and it is not this.
 */

/** A page's text with `\`-continuations and indentation collapsed, so a command written over five lines is one line. */
export function normalizeCommandLine(text: string): string {
  return text
    .replace(/\\\r?\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * One command, as a reader would type it.
 *
 * `repoRoot` is stripped from every argument: the guard runs in a temporary directory and passes absolute paths
 * where the page writes them relative to the repository, and a difference in prefix is not a difference in the
 * command. `substitutions` does the same for the two values the guard cannot take from the page - the loopback port
 * it was given, so it can run beside anything else - and each one is named where the guard calls this.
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
 * The commands the guard ran that the page does not print.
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
  const page = normalizeCommandLine(markdown);
  return commands.filter((argv) => {
    const typed = commandAsTyped(argv, repoRoot, substitutions);
    return typed.length > 0 && !page.includes(typed);
  });
}
