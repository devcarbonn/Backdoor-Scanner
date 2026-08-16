const net = require("net");
const tls = require("tls");

const SERVICE_MAP = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    5432: "postgresql",
    6379: "redis",
    8080: "http",
    8443: "https"
};

function serviceFromPort(port) {
    return SERVICE_MAP[port] || "unknown";
}

function cleanBanner(data) {
    return data
        .toString("utf8")
        .replace(/\0/g, "")
        .trim();
}

function extractVersion(text) {
    if (!text) {
        return null;
    }

    const patterns = [
        /OpenSSH[_\s-]?([0-9][\w.-]*)/i,
        /nginx\/([0-9][\w.-]*)/i,
        /Apache(?:\/|\s)([0-9][\w.-]*)/i,
        /vsftpd[_\s-]?([0-9][\w.-]*)/i,
        /ProFTPD\s+([0-9][\w.-]*)/i,
        /Postfix\s+([0-9][\w.-]*)/i,
        /Redis(?:\s+server)?\s+v?([0-9][\w.-]*)/i,
        /MySQL.*?([0-9]+\.[0-9]+\.[0-9]+)/i
    ];

    for (const pattern of patterns) {
        const match = text.match(pattern);

        if (match) {
            return match[1];
        }
    }

    return null;
}

function extractProduct(text, port) {
    if (!text) {
        return null;
    }

    if (/OpenSSH/i.test(text)) {
        return "OpenSSH";
    }

    if (/nginx/i.test(text)) {
        return "nginx";
    }

    if (/Apache/i.test(text)) {
        return "Apache HTTP Server";
    }

    if (/vsftpd/i.test(text)) {
        return "vsftpd";
    }

    if (/ProFTPD/i.test(text)) {
        return "ProFTPD";
    }

    if (/Redis/i.test(text)) {
        return "Redis";
    }

    if (/Postfix/i.test(text)) {
        return "Postfix";
    }

    if (/MySQL/i.test(text)) {
        return "MySQL";
    }

    return null;
}

function grabTCPBanner(
    host,
    port,
    timeout
) {
    return new Promise((resolve) => {
        const socket = new net.Socket();

        let data = "";
        let finished = false;

        function finish() {
            if (finished) return;

            finished = true;

            socket.destroy();

            resolve(data.trim());
        }

        socket.setTimeout(timeout);

        socket.on("data", (chunk) => {
            data += chunk.toString();

            if (data.length >= 4096) {
                finish();
            }
        });

        socket.once("connect", () => {
            
        });

        socket.once("timeout", finish);
        socket.once("error", finish);
        socket.once("close", finish);

        try {
            socket.connect(port, host);
        } catch {
            finish();
        }
    });
}

function grabHTTPBanner(
    host,
    port,
    secure,
    timeout
) {
    return new Promise((resolve) => {
        const options = {
            host,
            port,
            rejectUnauthorized: false
        };

        const socket = secure
            ? tls.connect(options)
            : net.connect(options);

        let data = "";
        let finished = false;

        function finish() {
            if (finished) return;

            finished = true;

            socket.destroy();

            resolve(data.trim());
        }

        socket.setTimeout(timeout);

        socket.once("secureConnect", sendRequest);
        socket.once("connect", sendRequest);

        function sendRequest() {
            if (finished) return;

            socket.write(
                `HEAD / HTTP/1.1\r\n` +
                `Host: ${host}\r\n` +
                `Connection: close\r\n` +
                `User-Agent: CarbonScanner/0.1\r\n` +
                `\r\n`
            );
        }

        socket.on("data", (chunk) => {
            data += chunk.toString();

            if (data.length >= 8192) {
                finish();
            }
        });

        socket.once("timeout", finish);
        socket.once("error", finish);
        socket.once("close", finish);
    });
}

async function detectService(
    host,
    port,
    options = {}
) {
    const timeout = options.timeout ?? 1200;

    const service = serviceFromPort(port);

    let banner = "";

    if (
        service === "http" ||
        service === "https"
    ) {
        banner = await grabHTTPBanner(
            host,
            port,
            service === "https",
            timeout
        );
    } else {
        banner = await grabTCPBanner(
            host,
            port,
            timeout
        );
    }

    banner = cleanBanner(banner);

    const product = extractProduct(
        banner,
        port
    );

    const version = extractVersion(
        banner
    );

    return {
        port,
        state: "open",
        service,
        product,
        version,
        banner
    };
}

async function detectServices(
    host,
    openPorts,
    options = {}
) {
    const results = [];

    for (const entry of openPorts) {
        const result = await detectService(
            host,
            entry.port,
            options
        );

        results.push(result);
    }

    return results;
}

module.exports = {
    detectService,
    detectServices,
    serviceFromPort
};