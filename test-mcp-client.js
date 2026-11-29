// End-to-end MCP test: connect over Streamable HTTP, list tools, call
// get_video_frames, and save the returned image blocks to disk for inspection.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import fs from "node:fs";

const base = process.env.MCP_URL || "http://127.0.0.1:8080/mcp";
const videoUrl = process.argv[2];
const timestamps = (process.argv[3] || "5,60,120").split(",").map(Number);

const client = new Client({ name: "vfmcp-test", version: "0.1.0" });
const headers = process.env.AUTH ? { Authorization: `Bearer ${process.env.AUTH}` } : {};
await client.connect(new StreamableHTTPClientTransport(new URL(base), { requestInit: { headers } }));

const tools = await client.listTools();
console.log("TOOLS:", tools.tools.map((t) => t.name).join(", "));

const res = await client.callTool({
  name: "get_video_frames",
  arguments: { url: videoUrl, timestamps, width: 640 },
});

console.log("isError:", !!res.isError);
let saved = 0;
for (const block of res.content) {
  if (block.type === "text") console.log("TEXT:", block.text);
  if (block.type === "image") {
    const buf = Buffer.from(block.data, "base64");
    const p = `/tmp/mcp_frame_${saved}.${block.mimeType === "image/png" ? "png" : "jpg"}`;
    fs.writeFileSync(p, buf);
    console.log(`IMAGE: ${block.mimeType} ${buf.length} bytes -> ${p}`);
    saved++;
  }
}
console.log("images saved:", saved);
await client.close();
