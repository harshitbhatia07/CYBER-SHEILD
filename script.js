// CyberShield: beginner-friendly client-side demo. No data is sent to a server.

const toolButtons = document.querySelectorAll(".tool-card");
const panels = document.querySelectorAll(".panel");
const workspaceTitle = document.getElementById("workspace-title");
const titles = {
  "url-panel": "URL Safety Check",
  "password-panel": "Password Checker",
  "ip-panel": "IP Address Validator",
  "learn-panel": "Networking Basics"
};

toolButtons.forEach(button => {
  button.addEventListener("click", () => {
    toolButtons.forEach(item => item.classList.remove("active"));
    panels.forEach(panel => panel.classList.remove("active"));
    button.classList.add("active");
    document.getElementById(button.dataset.panel).classList.add("active");
    workspaceTitle.textContent = titles[button.dataset.panel];
  });
});

function showResult(element, type, heading, message, details = []) {
  element.className = `result ${type}`;
  element.replaceChildren();
  const strong = document.createElement("strong");
  strong.textContent = heading;
  const paragraph = document.createElement("div");
  paragraph.textContent = message;
  element.append(strong, paragraph);
  if (details.length) {
    const list = document.createElement("ul");
    details.forEach(detail => {
      const li = document.createElement("li");
      li.textContent = detail;
      list.appendChild(li);
    });
    element.appendChild(list);
  }
}

// URL checks are simple pattern-based hints, not threat-intelligence lookups.
document.getElementById("check-url").addEventListener("click", () => {
  const input = document.getElementById("url-input").value.trim();
  const output = document.getElementById("url-result");
  if (!input) {
    showResult(output, "warn", "Enter a URL first", "Example: https://example.com");
    return;
  }

  let parsed;
  try {
    parsed = new URL(input.includes("://") ? input : `https://${input}`);
  } catch {
    showResult(output, "bad", "Invalid URL format", "Please enter a valid website address.");
    return;
  }

  const flags = [];
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== "https:") flags.push("The address does not use HTTPS.");
  if (parsed.username || parsed.password) flags.push("The URL contains username/password text before the host.");
  if (host.startsWith("xn--") || host.includes(".xn--")) flags.push("The domain contains an internationalized/punycode label.");
  if (/(\d{1,3}\.){3}\d{1,3}/.test(host)) flags.push("The host appears to use an IP address instead of a domain name.");
  if (host.split(".").length > 4) flags.push("The domain has an unusually large number of subdomains.");
  if (input.length > 100) flags.push("The URL is unusually long.");
  if (/@/.test(input)) flags.push("The URL contains an @ symbol, which can make addresses confusing.");
  if (/(login|verify|secure|account|update|free|gift|password)/i.test(parsed.pathname + parsed.search)) {
    flags.push("The path or query uses words sometimes seen in social-engineering links.");
  }

  if (flags.length) {
    showResult(output, "warn", "Caution: review this URL carefully", `Host detected: ${host}. ${flags.length} possible warning sign(s) found.`, flags);
  } else {
    showResult(output, "good", "No basic warning signs detected", `Host detected: ${host}. This simple check did not find common patterns. It cannot prove the site is safe.`);
  }
});

// Password characteristics are evaluated locally and are never stored.
const passwordInput = document.getElementById("password-input");
const strengthBar = document.getElementById("strength-bar");
const strengthLabel = document.getElementById("strength-label");
const strengthScore = document.getElementById("strength-score");
const tips = document.getElementById("password-tips");
passwordInput.addEventListener("input", () => {
  const value = passwordInput.value;
  const checks = [
    [value.length >= 12, "At least 12 characters"],
    [/[a-z]/.test(value), "Lowercase letter"],
    [/[A-Z]/.test(value), "Uppercase letter"],
    [/\d/.test(value), "Number"],
    [/[^A-Za-z0-9]/.test(value), "Symbol"]
  ];
  const score = checks.filter(item => item[0]).length;
  const labels = ["No password entered", "Very weak", "Weak", "Fair", "Good", "Strong"];
  strengthLabel.textContent = value ? labels[score] : labels[0];
  strengthScore.textContent = `${score} / 5`;
  strengthBar.style.width = `${score * 20}%`;
  strengthBar.style.background = score <= 1 ? "#ff6b7d" : score <= 3 ? "#ffbd5c" : "#42d392";
  tips.replaceChildren();
  checks.forEach(([passed, label]) => {
    const li = document.createElement("li");
    li.textContent = `${passed ? "✓" : "○"} ${label}`;
    if (passed) li.classList.add("pass");
    tips.appendChild(li);
  });
});
document.getElementById("toggle-password").addEventListener("click", event => {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  event.currentTarget.textContent = isHidden ? "Hide" : "Show";
});

// IPv4 syntax/range validation only; it does not perform a network scan.
document.getElementById("check-ip").addEventListener("click", () => {
  const value = document.getElementById("ip-input").value.trim();
  const output = document.getElementById("ip-result");
  const parts = value.split(".");
  const valid = parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255
  );
  if (!value) {
    showResult(output, "warn", "Enter an IP address", "Example: 192.168.1.1");
  } else if (valid) {
    showResult(output, "good", "Valid IPv4 format", `${value} contains four decimal octets in the 0–255 range. This does not confirm that the address is assigned or reachable.`);
  } else {
    showResult(output, "bad", "Invalid IPv4 format", "Use four numbers from 0 to 255 separated by dots. Example: 192.168.1.1");
  }
});

// Small multiple-choice quiz.
const questions = [
  {q:"What does DNS mainly do?", options:["Encrypts every file","Translates domain names to IP addresses","Blocks all malware","Creates passwords"], answer:1, explain:"DNS helps resolve a domain name, such as example.com, to an IP address."},
  {q:"Which is generally safer for visiting websites?", options:["HTTP","HTTPS","FTP","Telnet"], answer:1, explain:"HTTPS uses TLS encryption to protect data in transit between your browser and the website."},
  {q:"What should you do with an unexpected link asking for your password?", options:["Open it quickly","Share it with friends","Avoid it and verify through the official site","Enter a simple password"], answer:2, explain:"Do not use unexpected links for sign-in. Navigate to the official website or app yourself."}
];
let questionIndex = 0;
let answered = false;
let score = 0;
const questionText = document.getElementById("question-text");
const answerOptions = document.getElementById("answer-options");
const feedback = document.getElementById("quiz-feedback");
const nextButton = document.getElementById("next-question");

function renderQuestion() {
  const question = questions[questionIndex];
  answered = false;
  document.getElementById("question-count").textContent = `QUESTION ${questionIndex + 1} OF ${questions.length}`;
  const percent = Math.round(((questionIndex + 1) / questions.length) * 100);
  document.getElementById("quiz-progress").textContent = `${percent}%`;
  document.getElementById("quiz-progress-bar").style.width = `${percent}%`;
  questionText.textContent = question.q;
  feedback.textContent = "Choose the best answer.";
  nextButton.disabled = true;
  nextButton.textContent = questionIndex === questions.length - 1 ? "See results →" : "Next question →";
  answerOptions.replaceChildren();
  question.options.forEach((option, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = option;
    button.addEventListener("click", () => chooseAnswer(index));
    answerOptions.appendChild(button);
  });
}
function chooseAnswer(selected) {
  if (answered) return;
  answered = true;
  const question = questions[questionIndex];
  const buttons = answerOptions.querySelectorAll("button");
  buttons.forEach((button, index) => {
    button.disabled = true;
    if (index === question.answer) button.classList.add("correct");
    if (index === selected && selected !== question.answer) button.classList.add("wrong");
  });
  if (selected === question.answer) {
    score++;
    feedback.textContent = `Correct! ${question.explain}`;
  } else {
    feedback.textContent = `Not quite. ${question.explain}`;
  }
  nextButton.disabled = false;
}
nextButton.addEventListener("click", () => {
  if (!answered) return;
  if (questionIndex < questions.length - 1) {
    questionIndex++;
    renderQuestion();
  } else {
    document.getElementById("question-count").textContent = "QUIZ COMPLETED";
    document.getElementById("quiz-progress").textContent = "100%";
    document.getElementById("quiz-progress-bar").style.width = "100%";
    questionText.textContent = `You scored ${score} out of ${questions.length}!`;
    answerOptions.replaceChildren();
    feedback.textContent = score === 3 ? "Excellent work. Keep practising safe online habits." : "Good effort. Review the explanations and try again.";
    nextButton.disabled = false;
    nextButton.textContent = "Try again ↻";
    nextButton.onclick = () => {
      questionIndex = 0;
      score = 0;
      nextButton.onclick = null;
      renderQuestion();
    };
  }
});

renderQuestion();
