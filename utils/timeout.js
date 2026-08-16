function sleep(ms) {
    return new Promise(
        (resolve) =>
            setTimeout(resolve, ms)
    );
}

function withTimeout(
    promise,
    milliseconds
) {
    return Promise.race([
        promise,

        new Promise((_, reject) => {
            setTimeout(
                () =>
                    reject(
                        new Error(
                            "Operation timed out"
                        )
                    ),
                milliseconds
            );
        })
    ]);
}

module.exports = {
    sleep,
    withTimeout
};