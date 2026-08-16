const net = require("net");

function scanPort(host, port, timeout = 1000) {
    return new Promise((resolve) => {
        const socket = new net.Socket();

        let finished = false;

        function finish(result) {
            if (finished) return;

            finished = true;

            socket.destroy();

            resolve({
                port,
                ...result
            });
        }

        socket.setTimeout(timeout);

        socket.once("connect", () => {
            finish({
                state: "open"
            });
        });

        socket.once("timeout", () => {
            finish({
                state: "closed"
            });
        });

        socket.once("error", () => {
            finish({
                state: "closed"
            });
        });

        try {
            socket.connect(port, host);
        } catch {
            finish({
                state: "closed"
            });
        }
    });
}

async function scanPorts(
    host,
    ports,
    options = {}
) {
    const timeout = options.timeout ?? 1000;
    const concurrency = options.concurrency ?? 100;

    const results = [];

    for (
        let index = 0;
        index < ports.length;
        index += concurrency
    ) {
        const batch = ports.slice(
            index,
            index + concurrency
        );

        const batchResults = await Promise.all(
            batch.map((port) =>
                scanPort(host, port, timeout)
            )
        );

        results.push(...batchResults);
    }

    return results
        .filter(
            (result) =>
                result.state === "open"
        )
        .sort(
            (a, b) =>
                a.port - b.port
        );
}

module.exports = {
    scanPort,
    scanPorts
};