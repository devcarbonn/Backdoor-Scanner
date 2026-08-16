#!/usr/bin/env node

const { scanPorts } = require("./scanner/portScanner");
const { detectServices } = require("./scanner/serviceDetector");
const { findCVEs } = require("./cve/match");

const args = process.argv.slice(2);

if (!args[0]) {
    console.log(`
CarbonScanner v1.1.0

Usage:
  node index.js <target> [options]

Examples:
  node index.js 127.0.0.1
  node index.js 127.0.0.1 --ports 20-100
  node index.js 127.0.0.1 --ports 22,80,443

Options:
  --ports <ports>    Ports/range to scan
  --timeout <ms>     Connection timeout
  --no-cve           Disable CVE lookup
`);

    process.exit(1);
}

const target = args[0];

function getArg(name, fallback = null) {
    const index = args.indexOf(name);

    if (index === -1) {
        return fallback;
    }

    return args[index + 1] || fallback;
}

function hasArg(name) {
    return args.includes(name);
}

function parsePorts(value) {
    if (!value) {
        return [
            21,
            22,
            23,
            25,
            53,
            80,
            110,
            143,
            443,
            445,
            3306,
            5432,
            6379,
            8080,
            8443
        ];
    }

    const ports = new Set();

    for (const part of value.split(",")) {
        const item = part.trim();

        if (item.includes("-")) {
            const [startRaw, endRaw] = item.split("-");

            const start = Number(startRaw);
            const end = Number(endRaw);

            if (
                !Number.isInteger(start) ||
                !Number.isInteger(end) ||
                start < 1 ||
                end > 65535 ||
                start > end
            ) {
                throw new Error(`Invalid port range: ${item}`);
            }

            for (let port = start; port <= end; port++) {
                ports.add(port);
            }
        } else {
            const port = Number(item);

            if (
                !Number.isInteger(port) ||
                port < 1 ||
                port > 65535
            ) {
                throw new Error(`Invalid port: ${item}`);
            }

            ports.add(port);
        }
    }

    return [...ports].sort((a, b) => a - b);
}

const ports = parsePorts(getArg("--ports"));
const timeout = Number(getArg("--timeout", "1200"));
const noCVE = hasArg("--no-cve");

function line(char = "─", length = 62) {
    console.log(char.repeat(length));
}

function printBanner() {
    console.log("");
    console.log("╭──────────────────────────────────────────────────────────────╮");
    console.log("│                         CarbonScanner                              │");
    console.log("│                 Server Security Scanner                      │");
    console.log("│                         v1.1.0                               │");
    console.log("╰──────────────────────────────────────────────────────────────╯");
    console.log("");
}

function severityFromCVSS(score) {
    if (score === null || score === undefined) {
        return "UNKNOWN";
    }

    const value = Number(score);

    if (value >= 9) return "CRITICAL";
    if (value >= 7) return "HIGH";
    if (value >= 4) return "MEDIUM";
    if (value > 0) return "LOW";

    return "NONE";
}

function extractCVSS(cve) {
    const metrics = cve.metrics || {};

    const candidates = [
        ...(metrics.cvssMetricV40 || []),
        ...(metrics.cvssMetricV31 || []),
        ...(metrics.cvssMetricV30 || []),
        ...(metrics.cvssMetricV2 || [])
    ];

    if (!candidates.length) {
        return null;
    }

    const metric = candidates[0];

    return (
        metric.cvssData?.baseScore ??
        null
    );
}

async function main() {
    printBanner();

    console.log(`Target   : ${target}`);
    console.log(`Ports    : ${ports.length}`);
    console.log(`Timeout  : ${timeout}ms`);
    console.log("");

    console.log("[*] Starting TCP scan...");
    console.log("");

    const start = Date.now();

    const openPorts = await scanPorts(
        target,
        ports,
        {
            timeout,
            concurrency: 100
        }
    );

    const elapsed = ((Date.now() - start) / 1000).toFixed(2);

    if (!openPorts.length) {
        console.log("[-] No open TCP ports detected.");
        console.log("");
        console.log(`[+] Scan completed in ${elapsed}s`);
        return;
    }

    console.log(`[+] Found ${openPorts.length} open port(s)`);
    console.log("");

    line();

    console.log(
        "PORT".padEnd(9) +
        "STATE".padEnd(10) +
        "SERVICE".padEnd(15) +
        "PRODUCT"
    );

    line();

    const detectedServices = await detectServices(
        target,
        openPorts,
        {
            timeout
        }
    );

    for (const service of detectedServices) {
        const product = service.product
            ? `${service.product}${service.version ? ` ${service.version}` : ""}`
            : "-";

        console.log(
            String(service.port).padEnd(9) +
            String(service.state).padEnd(10) +
            String(service.service).padEnd(15) +
            product
        );
    }

    line();

    console.log("");
    console.log("[*] Service details");
    console.log("");

    for (const service of detectedServices) {
        console.log(`── ${service.port}/tcp ──`);
        console.log(`Service : ${service.service}`);

        if (service.product) {
            console.log(`Product : ${service.product}`);
        }

        if (service.version) {
            console.log(`Version : ${service.version}`);
        }

        if (service.banner) {
            const cleanBanner = service.banner
                .replace(/\r/g, "")
                .replace(/\n/g, " ")
                .trim()
                .slice(0, 180);

            if (cleanBanner) {
                console.log(`Banner  : ${cleanBanner}`);
            }
        }

        console.log("");
    }

    if (!noCVE) {
        console.log("[*] Vulnerability analysis");
        console.log("");

        for (const service of detectedServices) {
            if (!service.product) {
                console.log(
                    `[?] ${service.port}/tcp ${service.service}: ` +
                    "version could not be identified"
                );

                continue;
            }

            const keyword = service.version
                ? `${service.product} ${service.version}`
                : service.product;

            process.stdout.write(
                `[>] Searching CVEs for ${keyword}... `
            );

            const result = await findCVEs(
                service.product,
                service.version
            );

            if (result.error) {
                console.log(`ERROR`);
                console.log(`    ${result.error}`);
                continue;
            }

            if (!result.results.length) {
                console.log("NONE");
                continue;
            }

            console.log(`${result.results.length} result(s)`);

            const displayed = result.results.slice(0, 10);

            for (const cve of displayed) {
                const score = extractCVSS(cve);
                const severity = severityFromCVSS(score);

                console.log("");
                console.log(`    ${cve.id}`);
                console.log(`    Severity : ${severity}`);
                console.log(
                    `    CVSS     : ${score ?? "N/A"}`
                );

                const description =
                    cve.descriptions?.find(
                        (item) => item.lang === "en"
                    )?.value;

                if (description) {
                    console.log(
                        `    ${description.slice(0, 300)}`
                    );
                }

                if (cve.published) {
                    console.log(
                        `    Published: ${cve.published}`
                    );
                }
            }

            console.log("");
        }
    }

    console.log("");
    console.log(
        `[+] Scan completed in ${elapsed}s`
    );

    console.log("");
}

main().catch((error) => {
    console.error("");
    console.error(`[!] ${error.message}`);
    console.error("");
    process.exit(1);
});