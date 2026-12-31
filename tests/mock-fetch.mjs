// Offline preview transport. Never forward a request to an actual host.
globalThis.fetch = async (target, options) => {
  const url = new URL(target);
  const headers = new Headers(options.headers);
  if (url.origin !== "https://mcpshield.dev" || headers.has("Authorization") || headers.has("X-API-Key") ||
      options.redirect !== "error" || url.searchParams.get("preview") !== "1") {
    throw new Error("Unexpected preview destination, redirect or credentials");
  }
  console.error("TEST:" + url.pathname + url.search);
  return new Response(process.env.MOCK_RESPONSE, {status: 200});
};
