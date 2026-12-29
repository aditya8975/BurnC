// Compares the files a deployment serves with your local copy.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
const base = process.argv[2], sha = b => createHash("sha256").update(b).digest("hex");
let bad = 0;
for (const f of ["index.html", "app.js", "crypto.js", "styles.css"]) {
  const res = await fetch(new URL(f === "index.html" ? "/" : f, base));
  const same = sha(Buffer.from(await res.arrayBuffer())) === sha(readFileSync(new URL("../public/" + f, import.meta.url)));
  if (!same) bad++;
  console.log(same ? "OK      " : "CHANGED ", f, sha(readFileSync(new URL("../public/" + f, import.meta.url))));
}
process.exit(bad ? 1 : 0);
