import { createHash, randomBytes } from "node:crypto";

const token = randomBytes(32).toString("base64url");
const hash = createHash("sha256").update(token).digest("hex");

console.log("# Save TOKEN in the MCP client. Do not commit it, and do not paste it into chat.");
console.log(`TOKEN=${token}`);
console.log("");
console.log("# Set TOKEN_SHA256 as the Worker secret. This is not the token.");
console.log(`TOKEN_SHA256=${hash}`);
