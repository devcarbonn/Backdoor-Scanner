const NVD_API =
    "https://services.nvd.nist.gov/rest/json/cves/2.0";

async function searchCVE(keyword) {
    const url = new URL(NVD_API);

    url.searchParams.set(
        "keywordSearch",
        keyword
    );

    url.searchParams.set(
        "resultsPerPage",
        "20"
    );

    const response = await fetch(url, {
        headers: {
            "User-Agent":
                "CarbonScanner/0.1.0 Security Research Tool"
        }
    });

    if (!response.ok) {
        throw new Error(
            `NVD API returned HTTP ${response.status}`
        );
    }

    return response.json();
}

module.exports = {
    searchCVE
};