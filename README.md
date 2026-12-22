<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_white.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_black.svg">
  <img alt="codeclarity-logo" src="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_black.svg">
</picture>
<br>
<br>

Secure your software empower your team.

[![License](https://img.shields.io/github/license/codeclarityce/codeclarity-dev)](LICENSE)

<details open="open">
<summary>Table of Contents</summary>

- [CodeClarity Service - MCP](#codeclarity-service---mcp)
  - [Usage](#usage)
  - [Development](#development)
  - [Contributing](#contributing)
  - [Reporting Issues](#reporting-issues)

</details>

---

# CodeClarity Service - MCP

An [MCP](https://modelcontextprotocol.io) server that lets an AI assistant read a CodeClarity organization's
results. It reaches the instance only through the API, with an Organization token.

## Usage

An organization admin creates an Organization token of scope `read` on the instance's Organization tokens page.
The server reads the same variables as the `codeclarity` CLI and speaks MCP over stdin and stdout.

```sh
docker build -f .cloud/docker/Dockerfile -t codeclarity-mcp .
claude mcp add codeclarity \
  -e CODECLARITY_URL=https://codeclarity.example.com/api \
  -e CODECLARITY_ORG=<organization id> \
  -e CODECLARITY_TOKEN=ccot_... \
  -- docker run --rm -i -e CODECLARITY_URL -e CODECLARITY_ORG -e CODECLARITY_TOKEN codeclarity-mcp
```

Without Docker, Node 22 or later runs it: `pnpm install && pnpm build`, then `node dist/main.js` in place of
`docker run ...`.

Every tool only reads, and returns a summary of the API's answer:

| Tool                 | What it returns                                                                                           |
| -------------------- | --------------------------------------------------------------------------------------------------------- |
| `whoami`             | the organization the token reads, and how many projects it has                                            |
| `list_projects`      | the organization's projects, each with its most recent analysis                                           |
| `list_analyses`      | a project's analyses, the most recent first: status, branch, tag, failure reason                          |
| `get_findings`       | an analysis's vulnerabilities, the most serious first, down to `min_severity`, and its malicious packages |
| `list_licenses`      | an analysis's licenses and the dependencies under each, the policy violations first                       |
| `list_dependencies`  | an analysis's dependencies, the direct ones first: latest version, deprecation, license, workspaces       |
| `explain_dependency` | one dependency: license, latest version, vulnerabilities and the import paths to it                       |
| `fix_next`           | the organization's upgrades that fix the most first, each with its command                                |
| `get_vulnerability`  | one vulnerability: severity, EPSS, CISA listing, fixed versions and the projects it hits                  |
| `get_vex`            | a project's VEX statements: affected or not, and the exception that covers each, if any                   |

`get_findings`, `list_licenses`, `list_dependencies` and `explain_dependency` take a `project_id`, and read its most
recent ended analysis unless `analysis_id` names another one, and every workspace of it, such as `.` for the root and
one per nested project, unless `workspace` names one. They read up to four workspaces at once.

`list_projects`, `list_analyses`, `get_findings`, `list_licenses` and `list_dependencies` return at most `limit` rows
(50 by default, at most 500), so a large organization or monorepo does not fill the assistant's context. They say
`truncated: true` when the limit left some out, and `total` counts them all. `get_findings` keeps every malicious
package whatever the limit.

`get_vex` summarizes the OpenVEX document the instance exports for a project: one statement per vulnerable package
version, the ones an exception covers first, up to `limit`. It is how an assistant reads why a finding is hidden.

Like the web app, `get_findings` leaves out the findings an exception covers, that another source contradicts or that
every source retired. Its `hidden` output counts them per reason, so an empty list does not read as a clean project,
and `show_hidden: true` lists them too, each with `hidden_because`.

- Logs go to stderr as JSON; stdout carries only MCP messages.
- The server exits with code 1, naming every missing variable, when one of the three is not set.
- An instance with a private CA: point `NODE_EXTRA_CA_CERTS` at the CA certificate.

## Development

```sh
pnpm install
pnpm test          # vitest
pnpm lint:check    # eslint, with the api's rules
pnpm type-check
pnpm build         # CommonJS in dist/
```

`pnpm test:integration` calls every tool on a real instance, with the same three variables as the server. The
organization needs a project whose most recent ended analysis has findings, such as the dev stack's after an
analysis. Set `CODECLARITY_OTHER_TOKEN` to a `read` token of another organization to also check that the server
refuses it. Without the three variables, the tests are skipped.

## Contributing

If you'd like to contribute code or documentation, please see [CONTRIBUTING.md](https://github.com/CodeClarityCE/codeclarity-dev/blob/main/CONTRIBUTING.md) for guidelines on how to do so.

## Reporting Issues

Please report any issues with the setup process or other problems encountered while using this repository by opening a new issue in this project's GitHub page.
