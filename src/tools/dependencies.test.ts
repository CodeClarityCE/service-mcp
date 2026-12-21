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
 * Builds a SBOM entry as the API sends it, with the fields the tool drops
 *
 * @param name The dependency's name
 * @param version Its version
 * @param details What differs from a direct, production, up to date MIT dependency
 * @returns the entry
 */
function entry(
  name: string,
  version: string,
  details: Record<string, unknown> = {},
): unknown {
  return {
    name,
    version,
    newest_release: version,
    dev: false,
    prod: true,
    is_direct_count: 1,
    is_transitive_count: 0,
    ecosystem: "npm",
    source_plugin: "js-sbom",
    purl: `pkg:npm/${name}@${version}`,
    license: "MIT",
    ...details,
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

const analyses = page([
  { id: "a1", status: "completed", created_on: "2026-11-25T10:00:00Z" },
]);

describe("list_dependencies", () => {
  it("lists the direct dependencies first, then by name", async () => {
    const { client, urls } = await connect(200, [
      analyses,
      workspaces("."),
      page([
        entry("qs", "6.7.0", {
          is_direct_count: 0,
          newest_release: "6.13.0",
        }),
        entry("request", "2.88.2", {
          deprecated: true,
          deprecated_message: "request has been deprecated",
          license: "",
        }),
        entry("express", "4.17.1", { dev: true, prod: false }),
      ]),
    ]);

    const result = await client.callTool({
      name: "list_dependencies",
      arguments: { project_id: "p1" },
    });

    expect(urls[2]).toBe(
      "http://cc.test/api/org/org-1/projects/p1/analysis/a1/sbom?workspace=.&page=0&entries_per_page=100",
    );
    expect(result.structuredContent).toEqual({
      analysis_id: "a1",
      workspaces: ["."],
      total: 3,
      truncated: false,
      dependencies: [
        {
          name: "express",
          version: "4.17.1",
          latest_version: "4.17.1",
          direct: true,
          dev_only: true,
          deprecated: null,
          license: "MIT",
          ecosystem: "npm",
          workspaces: ["."],
        },
        {
          name: "request",
          version: "2.88.2",
          latest_version: "2.88.2",
          direct: true,
          dev_only: false,
          deprecated: "request has been deprecated",
          license: null,
          ecosystem: "npm",
          workspaces: ["."],
        },
        {
          name: "qs",
          version: "6.7.0",
          latest_version: "6.13.0",
          direct: false,
          dev_only: false,
          deprecated: null,
          license: "MIT",
          ecosystem: "npm",
          workspaces: ["."],
        },
      ],
    });
  });

  it("passes the search and filters to the API, in its words", async () => {
    const { client, urls } = await connect(200, [
      analyses,
      page([entry("qs", "6.7.0")]),
    ]);

    await client.callTool({
      name: "list_dependencies",
      arguments: {
        project_id: "p1",
        workspace: "api",
        search: "qs",
        filters: ["direct", "outdated"],
      },
    });

    expect(urls[1]).toBe(
      "http://cc.test/api/org/org-1/projects/p1/analysis/a1/sbom?workspace=api&search_key=qs&active_filters=user_installed%2Coutdated&page=0&entries_per_page=100",
    );
  });

  it("lists a dependency once with every workspace it is in", async () => {
    const { client } = await connect(200, (url) => {
      if (url.includes("/analyses?")) return analyses;
      if (url.endsWith("/sbom/workspaces")) return workspaces(".", "web");
      return url.includes("workspace=web")
        ? page([entry("qs", "6.7.0"), entry("vue", "3.5.0")])
        : page([entry("qs", "6.7.0", { is_direct_count: 0 })]);
    });

    const result = await client.callTool({
      name: "list_dependencies",
      arguments: { project_id: "p1" },
    });

    expect(result.structuredContent).toMatchObject({
      workspaces: [".", "web"],
      total: 2,
      dependencies: [
        { name: "qs", direct: true, workspaces: [".", "web"] },
        { name: "vue", workspaces: ["web"] },
      ],
    });
  });

  it("returns the direct dependencies up to limit, and says it cut", async () => {
    const { client } = await connect(200, [
      analyses,
      workspaces("."),
      page([
        entry("a-transitive", "1.0.0", { is_direct_count: 0 }),
        entry("b-direct", "1.0.0"),
      ]),
    ]);

    const result = await client.callTool({
      name: "list_dependencies",
      arguments: { project_id: "p1", limit: 1 },
    });

    expect(result.structuredContent).toMatchObject({
      total: 2,
      truncated: true,
      dependencies: [{ name: "b-direct" }],
    });
  });

  it("refuses a filter the API does not know", async () => {
    const { client, urls } = await connect(200, analyses);

    const result = await client.callTool({
      name: "list_dependencies",
      arguments: { project_id: "p1", filters: ["vulnerable"] },
    });

    expect(result.isError).toBe(true);
    expect(urls).toEqual([]);
  });
});
