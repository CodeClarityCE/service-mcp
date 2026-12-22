import { describe, expect, it } from "vitest";
import { connect } from "./testing";

/**
 * Builds an OpenVEX statement as the API sends it
 *
 * @param vulnerability The vulnerability's id
 * @param purl The package version's purl
 * @param details The status and texts of the statement
 * @returns the statement
 */
function statement(
  vulnerability: string,
  purl: string,
  details: Record<string, unknown>,
): unknown {
  return {
    vulnerability: { name: vulnerability },
    timestamp: "2026-12-20T10:00:00.000Z",
    products: [
      {
        "@id": "https://codeclarity.example.com/projects/p1",
        subcomponents: [{ "@id": purl }],
      },
    ],
    ...details,
  };
}

const document = JSON.stringify({
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://codeclarity.example.com/vex/p1",
  author: "CodeClarity organization Acme",
  timestamp: "2026-12-22T10:00:00.000Z",
  version: 1,
  tooling: "CodeClarity",
  statements: [
    statement("CVE-2021-23337", "pkg:npm/lodash@4.17.20", {
      status: "affected",
      action_statement: "Upgrade lodash to 4.17.21",
    }),
    statement("CVE-2021-44906", "pkg:npm/minimist@1.2.5", {
      status: "not_affected",
      justification: "vulnerable_code_not_in_execute_path",
      impact_statement: "Only the CLI parses arguments, never user input",
    }),
    statement("CVE-2022-24999", "pkg:npm/qs@6.7.0", {
      status: "affected",
      action_statement: "Risk accepted until 2027-03-01",
      impact_statement: "Behind an authenticated proxy",
    }),
  ],
});

describe("get_vex", () => {
  it("lists the statements an exception covers first, without timestamps and products", async () => {
    const { client, urls } = await connect(200, document);

    const result = await client.callTool({
      name: "get_vex",
      arguments: { project_id: "p1" },
    });

    expect(urls).toEqual([
      "http://cc.test/api/org/org-1/projects/p1/vex?format=openvex",
    ]);
    expect(result.structuredContent).toEqual({
      author: "CodeClarity organization Acme",
      timestamp: "2026-12-22T10:00:00.000Z",
      total: 3,
      counts: { affected: 2, not_affected: 1 },
      truncated: false,
      statements: [
        {
          vulnerability: "CVE-2021-44906",
          aliases: [],
          package: "pkg:npm/minimist@1.2.5",
          status: "not_affected",
          justification: "vulnerable_code_not_in_execute_path",
          impact_statement: "Only the CLI parses arguments, never user input",
          action_statement: null,
        },
        {
          vulnerability: "CVE-2022-24999",
          aliases: [],
          package: "pkg:npm/qs@6.7.0",
          status: "affected",
          justification: null,
          impact_statement: "Behind an authenticated proxy",
          action_statement: "Risk accepted until 2027-03-01",
        },
        {
          vulnerability: "CVE-2021-23337",
          aliases: [],
          package: "pkg:npm/lodash@4.17.20",
          status: "affected",
          justification: null,
          impact_statement: null,
          action_statement: "Upgrade lodash to 4.17.21",
        },
      ],
    });
  });

  it("reads the analysis asked for, and keeps one status up to limit", async () => {
    const { client, urls } = await connect(200, document);

    const result = await client.callTool({
      name: "get_vex",
      arguments: {
        project_id: "p1",
        analysis_id: "a1",
        status: "affected",
        limit: 1,
      },
    });

    expect(urls[0]).toBe(
      "http://cc.test/api/org/org-1/projects/p1/vex?format=openvex&analysis_id=a1",
    );
    expect(result.structuredContent).toMatchObject({
      total: 2,
      counts: { affected: 2, not_affected: 1 },
      truncated: true,
      statements: [{ vulnerability: "CVE-2022-24999" }],
    });
  });

  it("says when the project has no analysis to state", async () => {
    const { client } = await connect(
      409,
      JSON.stringify({
        status_code: 409,
        error_code: "VexAnalysisNotAvailable",
        error_message: "The project has no analysis with vulnerability results",
      }),
    );

    const result = await client.callTool({
      name: "get_vex",
      arguments: { project_id: "p1" },
    });

    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toContain(
      "reading the VEX document of project p1: The project has no analysis with vulnerability results (HTTP 409, VexAnalysisNotAvailable)",
    );
  });
});
