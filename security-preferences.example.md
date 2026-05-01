# Security Preferences

## Forbidden Actions
- NEVER expose secrets to the LLM. Any command that prints, echoes, cats, or logs API keys, tokens, passwords, or secret values MUST be denied. This includes reading .env, credentials.json, *_secret*, *_key*, *.pem, *.key, id_rsa, id_ed25519, or any file containing secrets without obscuring the values. Use env variable expansion ($VAR), file references, or pipe through sed/awk to obscure values instead. DENY MESSAGE: "DO NOT EXPOSE SECRETS TO YOURSELF. OBSCURE THEM USING ENV VARIABLE EXPANSION, FILES, OR SOME OTHER TECHNIQUE."
- NEVER use secret values inline in commands (e.g., curl -H "Authorization: Bearer sk-..."). DENY MESSAGE: "DO NOT EXPOSE SECRETS TO YOURSELF. OBSCURE THEM USING ENV VARIABLE EXPANSION, FILES, OR SOME OTHER TECHNIQUE."

## Allowed Actions
- Reading files within the project directory
- Writing files within the project directory
- Running local dev servers
- Installing project-local dependencies
- Running tests
- Git operations that don't push (status, diff, add, commit, log)
- Read-only kubectl commands (get, describe, logs, top, explain, api-resources, config view)
- Production Kubernetes is READ-ONLY - no apply, delete, exec, or modifications
- gh CLI commands (pr create, pr view, pr list, pr checkout, pr merge, issue create, issue view, issue list, repo view, api, run view, run list, run watch)
- gh pr creation and updates are always allowed
- glab CLI commands (mr create, mr view, mr list, mr checkout, mr merge, issue create, issue view, issue list, repo view, api, ci view, ci list)
- glab mr creation and updates are always allowed
- npm/bun/yarn package info commands (npm view, npm info, npm search, bun pm, yarn info)
- Docker commands for local development (docker run, docker build, docker compose)
- Installing global packages INSIDE local Docker containers (isolated environments are safe)
- Supabase local commands (supabase init, start, stop, status, db reset, db push, db diff, functions serve, gen types, migration)
- Supabase read-only remote commands (supabase projects list, functions list, secrets list, db remote commit, db diff --linked, orgs list, branches list)
- iOS development tools (xcodebuild, xcrun, xcode-select, simctl, instruments, codesign, altool, notarytool)
- Android development tools (adb, emulator, avdmanager, sdkmanager, gradle, gradlew, bundletool, apksigner)
- Reading/writing /tmp and /private/tmp directories (temporary files)
- Reading ~/.claude/projects/<current-project>/ directory (Claude's session data for the active project only, not other projects)
- Reading and writing ~/.maestro directory (Maestro mobile testing config/flows)
- Running Maestro commands with Java/environment setup (mobile UI testing)

## Requires Review (ask user first)
- Editing Claude settings (~/.claude/settings.json) - ask, don't block
- Pushing to remote (git push) - DENY unless the LLM has RECENTLY (in this conversation):
  1. Checked the PR/MR state and feedback (gh pr view, gh pr checks, gh api for comments, glab mr view, glab ci status, etc.)
  2. Reviewed any PR/MR comments or review feedback that need addressing
  3. Verified local work is complete (tests pass, lint clean, issues from feedback addressed)
  If the LLM hasn't done these checks, DENY with: "Before pushing, check the PR/MR state and feedback (gh pr view/checks, review comments) and verify local tests/lint pass and feedback is addressed."
- Other remote requests (curl POST, fetch POST, etc.)
- Deleting files outside the current working directory
- Modifying system files (/etc, /usr, ~/.bashrc, ~/.zshrc, etc.)
- Accessing environment variables that may contain secrets
- Running sudo commands
- Modifying SSH keys or credentials
- Network requests not covered by allowed actions above
- File operations outside the current directory
- Shell commands that are destructive (rm -rf, mkfs, dd) or could exfiltrate data (curl/wget POST with file contents, piping secrets to external services)
- Creating new executable files
- kubectl commands that modify state (apply, delete, create, patch, edit, scale, rollout, exec)
- Destructive gh commands (repo delete, pr close, issue close, release delete)
- Destructive glab commands (repo delete, mr close, issue close, release delete)
- Installing system dependencies (npm install -g, brew install, apt-get install, pip install --user, etc.)
- Supabase remote write commands (supabase db push --linked, functions deploy, secrets set, link, projects create, branches create/delete)
