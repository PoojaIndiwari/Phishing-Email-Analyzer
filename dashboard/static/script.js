document.addEventListener("DOMContentLoaded", () => {

    const uploadForm = document.querySelector(".upload-form");
    const fileInput = document.querySelector('input[name="email_file"]');
    const analyzeButton = document.querySelector(".analyze-button");

    // --------------------------------------------------
    // FILE SELECTION
    // --------------------------------------------------

    if (fileInput) {

        fileInput.addEventListener("change", () => {

            if (fileInput.files.length > 0) {

                const file = fileInput.files[0];

                if (!file.name.toLowerCase().endsWith(".eml")) {

                    alert("Please select a valid .eml email file.");

                    fileInput.value = "";

                    return;
                }

                console.log(
                    "Selected email:",
                    file.name
                );
            }
        });
    }


    // --------------------------------------------------
    // ANALYZE EMAIL
    // --------------------------------------------------

    if (uploadForm) {

        uploadForm.addEventListener("submit", () => {

            if (!fileInput.files.length) {

                alert("Please select an .eml file.");

                return;
            }

            if (analyzeButton) {

                analyzeButton.disabled = true;

                analyzeButton.innerHTML =
                    "ANALYZING EMAIL...";
            }
        });
    }


    // --------------------------------------------------
    // LOAD DASHBOARD DATA
    // --------------------------------------------------

    loadDashboardStats();

    loadLatestAnalysis();

});


// --------------------------------------------------
// DASHBOARD STATISTICS
// --------------------------------------------------

async function loadDashboardStats() {

    try {

        const response = await fetch("/api/stats");

        const data = await response.json();

        console.log(
            "Dashboard statistics:",
            data
        );

        updateElement(
            "[data-stat='emails']",
            data.email_count
        );

        updateElement(
            "[data-stat='threats']",
            data.threat_count
        );

        updateElement(
            "[data-stat='urls']",
            data.malicious_urls
        );

        updateElement(
            "[data-stat='risk']",
            data.average_risk
        );

    } catch (error) {

        console.error(
            "Unable to load dashboard statistics:",
            error
        );
    }
}


// --------------------------------------------------
// LATEST ANALYSIS
// --------------------------------------------------

async function loadLatestAnalysis() {

    try {

        const response = await fetch("/api/latest");

        const result = await response.json();

        if (!result.success) {
            return;
        }

        const data = result.data;

        const risk = data.risk || {};

        updateElement(
            "[data-latest='score']",
            risk.risk_score
        );

        updateElement(
            "[data-latest='severity']",
            risk.severity
        );

        updateElement(
            "[data-latest='verdict']",
            risk.verdict
        );

        updateElement(
            "[data-latest='subject']",
            data.email?.subject || "Unknown"
        );

    } catch (error) {

        console.error(
            "Unable to load latest analysis:",
            error
        );
    }
}


// --------------------------------------------------
// SAFE DOM UPDATE
// --------------------------------------------------

function updateElement(selector, value) {

    const element = document.querySelector(selector);

    if (element) {
        element.textContent = value;
    }
}