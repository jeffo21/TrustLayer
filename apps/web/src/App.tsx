import { FormEvent, useState } from "react";
import "./App.css";

type Evidence = {
  status: "success" | "warning" | "danger";
  title: string;
  detail: string;
};

type ApiScanResult = {
  submittedUrl: string;
  hostname: string;
  protocol: string;
  addresses: string[];
  score: number;
  riskLevel: "Low Risk" | "Moderate Risk" | "High Risk";
  recommendation: string;
  evidence: Evidence[];
  scannedAt: string;
  scanVersion: string;
};

type ScanStatus = "idle" | "scanning" | "complete";

const scanSteps = [
  "Validating website address",
  "Checking HTTPS security",
  "Reviewing domain signals",
  "Checking reputation indicators",
  "Generating trust report",
];

function normalizeUrl(value: string): URL | null {
  const trimmedValue = value.trim();

  if (!trimmedValue) {
    return null;
  }

  try {
    const formattedValue =
      trimmedValue.startsWith("http://") ||
      trimmedValue.startsWith("https://")
        ? trimmedValue
        : `https://${trimmedValue}`;

    const url = new URL(formattedValue);

    if (!["http:", "https:"].includes(url.protocol)) {
      return null;
    }

    return url;
  } catch {
    return null;
  }
}

export default function App() {
  const [inputValue, setInputValue] = useState("");
  const [status, setStatus] = useState<ScanStatus>("idle");
  const [currentStep, setCurrentStep] = useState(0);
  const [errorMessage, setErrorMessage] = useState("");
  const [result, setResult] = useState<ApiScanResult | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const normalizedUrl = normalizeUrl(inputValue);

    if (!normalizedUrl) {
      setErrorMessage("Enter a valid website address.");
      return;
    }

    setErrorMessage("");
    setResult(null);
    setStatus("scanning");
    setCurrentStep(0);

    try {
      for (let index = 0; index < scanSteps.length; index += 1) {
        setCurrentStep(index);

        await new Promise((resolve) => {
          window.setTimeout(resolve, 500);
        });
      }

      const response = await fetch("/api/analyze-url", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          url: normalizedUrl.href,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || "The scan could not be completed.");
      }

      setResult(data as ApiScanResult);
      setStatus("complete");
    } catch (error) {
      setStatus("idle");
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "The scanner could not connect to the TrustLayer API.",
      );
    }
  }

  function handleNewScan() {
    setInputValue("");
    setResult(null);
    setErrorMessage("");
    setCurrentStep(0);
    setStatus("idle");
  }

  return (
    <main className="app">
      <section className="scanner-card">
        <header className="brand-header">
          <div className="shield" aria-hidden="true">
            ✓
          </div>

          <div>
            <h1>TrustLayer</h1>
            <p>Know Before You Trust</p>
          </div>
        </header>

        {status === "idle" && (
          <form className="scan-form" onSubmit={handleSubmit}>
            <div className="intro">
              <span className="eyebrow">Website investigation</span>
              <h2>Can you trust this website?</h2>
              <p>
                Paste a website address to begin a preliminary TrustLayer scan.
              </p>
            </div>

            <label htmlFor="website-url">Website address</label>

            <input
              id="website-url"
              type="text"
              value={inputValue}
              onChange={(event) => setInputValue(event.target.value)}
              placeholder="https://example.com"
              autoComplete="url"
            />

            {errorMessage && (
              <p className="error-message" role="alert">
                {errorMessage}
              </p>
            )}

            <button type="submit">Start investigation</button>

            <p className="demo-notice">
              This preliminary scan checks live DNS information, HTTPS usage,
              and suspicious hostname patterns. More security data sources are
              coming next.
            </p>
          </form>
        )}

        {status === "scanning" && (
          <section className="scanning-state" aria-live="polite">
            <div className="spinner"></div>

            <span className="eyebrow">Investigation in progress</span>
            <h2>Analyzing website</h2>

            <p className="current-step">{scanSteps[currentStep]}...</p>

            <div className="progress-track">
              <div
                className="progress-bar"
                style={{
                  width: `${((currentStep + 1) / scanSteps.length) * 100}%`,
                }}
              ></div>
            </div>

            <div className="step-list">
              {scanSteps.map((step, index) => (
                <div
                  className={`scan-step ${
                    index < currentStep
                      ? "finished"
                      : index === currentStep
                        ? "active"
                        : ""
                  }`}
                  key={step}
                >
                  <span>
                    {index < currentStep
                      ? "✓"
                      : index === currentStep
                        ? "•"
                        : ""}
                  </span>

                  <p>{step}</p>
                </div>
              ))}
            </div>
          </section>
        )}

        {status === "complete" && result && (
          <section className="report">
            <div className="report-heading">
              <div>
                <span className="eyebrow">Trust report</span>
                <h2>{result.hostname}</h2>
              </div>

              <span
                className={`risk-badge ${result.riskLevel
                  .toLowerCase()
                  .replaceAll(" ", "-")}`}
              >
                {result.riskLevel}
              </span>
            </div>

            <div className="score-section">
              <div
                className="score-circle"
                style={{
                  background: `conic-gradient(
                    var(--score-color) 0 ${result.score}%,
                    #e2e8f0 ${result.score}% 100%
                  )`,
                }}
              >
                <div>
                  <strong>{result.score}</strong>
                  <span>/ 100</span>
                </div>
              </div>

              <div>
                <span className="score-label">Trust score</span>
                <h3>{result.riskLevel}</h3>
                <p>{result.recommendation}</p>
              </div>
            </div>

            <div className="evidence-section">
              <h3>Evidence</h3>

              {result.evidence.map((item) => (
                <div
                  className="evidence-row"
                  key={`${item.title}-${item.detail}`}
                >
                  <span
                    className={
                      item.status === "success"
                        ? "evidence-success"
                        : item.status === "warning"
                          ? "evidence-warning"
                          : "evidence-danger"
                    }
                  >
                    {item.status === "success"
                      ? "✓"
                      : item.status === "warning"
                        ? "!"
                        : "×"}
                  </span>

                  <div>
                    <strong>{item.title}</strong>
                    <p>{item.detail}</p>
                  </div>
                </div>
              ))}
            </div>

            {result.addresses.length > 0 && (
              <div className="recommendation">
                <span>Resolved IP addresses</span>
                <strong>{result.addresses.join(", ")}</strong>
              </div>
            )}

            <div className="recommendation">
              <span>Recommendation</span>
              <strong>{result.recommendation}</strong>
            </div>

            <button className="secondary-button" onClick={handleNewScan}>
              Analyze another website
            </button>
          </section>
        )}
      </section>
    </main>
  );
}