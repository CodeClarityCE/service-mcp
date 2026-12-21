import { describe, expect, it } from "vitest";
import { connect } from "./testing";

/**
 * Builds a page of a paginated answer
 *
 * @param data The page's items
 * @returns the page as the API sends it
 */
function page(data: unknown[]): string {
  return JSON.stringify({
    data,
    page: 0,
    total_pages: 1,
    total_entries: data.length,
  });
}

/**
 * Builds a finding as the API sends it, with the details the tool drops
 *
 * @param id The vulnerability's id
 * @param severityClass The severity class, such as HIGH
 * @param score The CVSS score
 * @returns the finding
 */
function finding(id: string, severityClass: string, score: number): unknown {
  return {
    Vulnerability: id,
    Severity: { Severity: score, SeverityClass: severityClass, Vectors: [] },
    Affected: [
      {
        AffectedDependency: "minimist",
        AffectedVersion: "1.2.5",
        OSVMatch: { Dependency: {} },
      },
    ],
    Description: `${id} description`,
    Sources: ["OSV"],
  };
}

/**
 * Builds the API's answer listing an analysis's workspaces
 *
 * @param names The workspaces
 * @returns the answer
 */
function workspaces(...names: string[]): string {
  return JSON.stringify({
    data: { workspaces: names, package_manager: "NPM" },
  });
}

const noMaliciousPackages = JSON.stringify({ data: [] });

const analyses = page([
  { id: "a1", status: "completed", created_on: "2026-11-24T10:00:00Z" },
  { id: "a2", status: "completed", created_on: "2026-11-25T10:00:00Z" },
  { id: "a3", status: "started", created_on: "2026-11-25T11:00:00Z" },
]);

describe("get_findings", () => {
  it("reads the most recent ended analysis, the most serious finding first", async () => {
    const { client, urls } = await connect(200, [
      analyses,
      workspaces("."),
      page([
        finding("CVE-2021-23337", "HIGH", 7.2),
        finding("CVE-2021-44906", "CRITICAL", 9.8),
      ]),
      JSON.stringify({
        data: [
          {
            AdvisoryId: "MAL-2024-1",
            AffectedDependency: "evil-pkg",
            AffectedVersion: "1.0.0",
            DirectDependency: false,
            Summary: "Malicious code in evil-pkg (npm)",
            Details: "The package runs a postinstall script.",
            References: ["https://example.com/MAL-2024-1"],
          },
        ],
      }),
    ]);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1" },
    });

    expect(urls.slice(1)).toEqual([
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/sbom/workspaces",
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities?workspace=.&page=0&entries_per_page=100",
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities/malicious-packages?workspace=.",
    ]);
    expect(result.structuredContent).toEqual({
      analysis_id: "a2",
      workspaces: ["."],
      total: 2,
      hidden: null,
      truncated: false,
      findings: [
        {
          vulnerability: "CVE-2021-44906",
          severity: "CRITICAL",
          score: 9.8,
          affected: ["minimist@1.2.5"],
          workspaces: ["."],
          description: "CVE-2021-44906 description",
          hidden_because: [],
        },
        {
          vulnerability: "CVE-2021-23337",
          severity: "HIGH",
          score: 7.2,
          affected: ["minimist@1.2.5"],
          workspaces: ["."],
          description: "CVE-2021-23337 description",
          hidden_because: [],
        },
      ],
      malicious_packages: [
        {
          advisory: "MAL-2024-1",
          dependency: "evil-pkg@1.0.0",
          direct: false,
          summary: "Malicious code in evil-pkg (npm)",
          workspaces: ["."],
        },
      ],
    });
  });

  it("lists a vulnerability once with every workspace it is in", async () => {
    const maliciousPackage = JSON.stringify({
      data: [
        {
          AdvisoryId: "MAL-2024-1",
          AffectedDependency: "evil-pkg",
          AffectedVersion: "1.0.0",
          DirectDependency: false,
        },
      ],
    });
    const { client, urls } = await connect(200, (url) => {
      if (url.includes("/analyses?")) return analyses;
      if (url.endsWith("/sbom/workspaces")) return workspaces(".", "tools");
      if (url.includes("/malicious-packages")) return maliciousPackage;
      return url.includes("workspace=tools")
        ? page([
            {
              ...(finding("CVE-1", "HIGH", 7) as object),
              Affected: [
                { AffectedDependency: "minimist", AffectedVersion: "0.0.8" },
              ],
            },
            finding("CVE-2", "LOW", 2),
          ])
        : page([finding("CVE-1", "HIGH", 7)]);
    });

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1" },
    });

    // Both workspaces' findings are asked for before either one's malicious packages.
    expect(urls.slice(2, 4)).toEqual([
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities?workspace=.&page=0&entries_per_page=100",
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities?workspace=tools&page=0&entries_per_page=100",
    ]);
    expect(result.structuredContent).toMatchObject({
      workspaces: [".", "tools"],
      total: 2,
      findings: [
        {
          vulnerability: "CVE-1",
          affected: ["minimist@1.2.5", "minimist@0.0.8"],
          workspaces: [".", "tools"],
        },
        { vulnerability: "CVE-2", workspaces: ["tools"] },
      ],
      malicious_packages: [
        { dependency: "evil-pkg@1.0.0", workspaces: [".", "tools"] },
      ],
    });
  });

  it("reads only the workspace asked for", async () => {
    const { client, urls } = await connect(200, [
      analyses,
      page([finding("CVE-1", "HIGH", 7)]),
      noMaliciousPackages,
    ]);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1", workspace: "tools" },
    });

    expect(urls[1]).toBe(
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities?workspace=tools&page=0&entries_per_page=100",
    );
    expect(result.structuredContent).toMatchObject({
      workspaces: ["tools"],
      total: 1,
    });
  });

  it("keeps only the findings at or above min_severity", async () => {
    const { client } = await connect(200, [
      analyses,
      workspaces("."),
      page([
        finding("CVE-1", "LOW", 2),
        finding("CVE-2", "HIGH", 7),
        finding("CVE-3", "MEDIUM", 5),
      ]),
      noMaliciousPackages,
    ]);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1", min_severity: "MEDIUM" },
    });

    expect(result.structuredContent).toMatchObject({
      total: 3,
      findings: [{ vulnerability: "CVE-2" }, { vulnerability: "CVE-3" }],
      malicious_packages: [],
    });
  });

  it("returns the most serious findings up to limit, and says it cut", async () => {
    const { client } = await connect(200, [
      analyses,
      workspaces("."),
      page([
        finding("CVE-1", "LOW", 2),
        finding("CVE-2", "CRITICAL", 9.8),
        finding("CVE-3", "HIGH", 7),
      ]),
      noMaliciousPackages,
    ]);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1", limit: 2 },
    });

    expect(result.structuredContent).toMatchObject({
      total: 3,
      truncated: true,
      findings: [{ vulnerability: "CVE-2" }, { vulnerability: "CVE-3" }],
    });
  });

  it("counts what the default view hides, over every workspace", async () => {
    /**
     * Builds a page of findings that says what it left out
     *
     * @param contradicted The contradicted instances
     * @param excepted The excepted instances
     * @returns the page as the API sends it
     */
    const pageWithHidden = (contradicted: number, excepted: number): string =>
      JSON.stringify({
        ...(JSON.parse(page([])) as object),
        hidden_counts: { contradicted, retired_all: 1 },
        excepted_instance_count: excepted,
      });
    const { client } = await connect(200, (url) => {
      if (url.includes("/analyses?")) return analyses;
      if (url.endsWith("/sbom/workspaces")) return workspaces(".", "tools");
      if (url.includes("/malicious-packages")) return noMaliciousPackages;
      return url.includes("workspace=tools")
        ? pageWithHidden(0, 1)
        : pageWithHidden(2, 3);
    });

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1" },
    });

    expect(result.structuredContent).toMatchObject({
      total: 0,
      hidden: { contradicted: 2, retired_all: 2, excepted: 4 },
      findings: [],
    });
  });

  it("lists the hidden findings with show_hidden, each saying why", async () => {
    const hiddenFinding = {
      ...(finding("CVE-1", "HIGH", 7) as object),
      Affected: [
        {
          AffectedDependency: "minimist",
          AffectedVersion: "1.2.5",
          Hidden: "contradicted",
        },
        {
          AffectedDependency: "minimist",
          AffectedVersion: "0.0.8",
          exception: {
            kind: "accepted_risk",
            justification: null,
            statement: "Only used in tests",
            expires_on: null,
          },
        },
      ],
    };
    const { client, urls } = await connect(200, [
      analyses,
      page([hiddenFinding]),
      noMaliciousPackages,
    ]);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1", workspace: ".", show_hidden: true },
    });

    expect(urls[1]).toBe(
      "http://cc.test/api/org/org-1/projects/p1/analysis/a2/vulnerabilities?workspace=.&show_contradicted=true&show_retired=true&show_excepted=true&page=0&entries_per_page=100",
    );
    expect(result.structuredContent).toMatchObject({
      findings: [
        {
          vulnerability: "CVE-1",
          hidden_because: ["contradicted", "excepted"],
        },
      ],
    });
  });

  it("refuses an analysis that has not ended", async () => {
    const { client } = await connect(200, analyses);

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1", analysis_id: "a3" },
    });

    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toContain(
      "analysis a3 is started, so it has no results yet",
    );
  });

  it("says when the project has no ended analysis", async () => {
    const { client } = await connect(200, page([]));

    const result = await client.callTool({
      name: "get_findings",
      arguments: { project_id: "p1" },
    });

    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toContain(
      "project p1 has no ended analysis yet",
    );
  });
});
