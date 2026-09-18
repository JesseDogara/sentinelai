"use strict";
const scanType = document.getElementById("scan_type");
const target = document.getElementById("target");
const help = document.getElementById("scan-help");
const reverse = document.getElementById("reverse-option");
const button = document.getElementById("scan-button");
const progress = document.getElementById("scan-progress");
const bountyOptions = document.getElementById("bounty-options");
const program = document.getElementById("program_id");
const policyConfirmed = document.getElementById("policy_confirmed");
const descriptions = {
  website: ["Website URL", "https://example.com", "Checks HTTPS and common security headers using a GET request. Website redirects are followed."],
  api: ["API URL or endpoint", "https://api.example.com/v1/status", "One GET without credentials or redirects. Response bodies are not inspected. Saved query values are redacted."],
  domain: ["Domain name", "example.com", "Reads A, AAAA, CNAME, MX, NS, TXT and CAA records for the exact name. No subdomain discovery. DNS queries use your configured resolver and have a 15-second total budget."],
  ip: ["IPv4 or IPv6 address", "127.0.0.1", "Explains the address locally. Enable reverse DNS to send one PTR query to your configured resolver. No ports or services are probed."],
  bounty: ["Exact in-scope URL", "https://konghq.com", "Runs only the bounded checks allowed by the selected SentinelAI policy profile. It does not prove a vulnerability."]
};
function updateForm() {
  const [label, placeholder, description] = descriptions[scanType.value];
  document.getElementById("target-label").textContent = label;
  target.placeholder = placeholder;
  help.textContent = description;
  reverse.hidden = scanType.value !== "ip";
  reverse.querySelector("input").disabled = reverse.hidden;
  const bounty = scanType.value === "bounty";
  bountyOptions.hidden = !bounty;
  program.disabled = !bounty;
  policyConfirmed.disabled = !bounty;
  policyConfirmed.required = bounty;
  if (bounty) target.placeholder = program.selectedOptions[0].dataset.placeholder;
}
scanType.addEventListener("change", updateForm);
program.addEventListener("change", updateForm);
scanType.form.addEventListener("submit", () => {
  button.disabled = true;
  button.textContent = "Assessing…";
  progress.hidden = false;
});
window.addEventListener("pageshow", () => {
  button.disabled = false;
  button.textContent = "Run assessment";
  progress.hidden = true;
  updateForm();
});
updateForm();
