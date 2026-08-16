const { searchCVE } = require("./nvd");

async function findCVEs(
    product,
    version = null
) {
    const keyword = version
        ? `${product} ${version}`
        : product;

    try {
        const data =
            await searchCVE(keyword);

        return {
            error: null,
            results:
                data.vulnerabilities?.map(
                    (entry) => entry.cve
                ) || []
        };
    } catch (error) {
        return {
            error: error.message,
            results: []
        };
    }
}

module.exports = {
    findCVEs
};