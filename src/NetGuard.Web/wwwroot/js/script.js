(() => {
  const form = document.getElementById("scan-form");
  const input = document.getElementById("target");
  const wrap = input.closest(".input-wrap");
  const btn = document.getElementById("scan-btn");
  const label = btn.querySelector(".btn-label");
  const msg = document.getElementById("scan-msg");
  const progress = document.getElementById("progress");
  const bar = progress.querySelector("span");

  // IPv4 (192.168.1.100) أو CIDR (192.168.1.0/24)
  const octet = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
  const ipv4 = `${octet}\\.${octet}\\.${octet}\\.${octet}`;
  const hostname = "([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}";
  const pattern = new RegExp(`^(${ipv4}(\\/(3[0-2]|[12]?\\d))?|${hostname})$`, "i");

  // placeholder أقصر على الموبايل عشان ما يتقطعش
  const mq = window.matchMedia("(max-width: 520px)");
  const setPlaceholder = () => { input.placeholder = mq.matches ? "192.168.1.0/24" : "e.g. 192.168.1.100 or 192.168.1.0/24"; };
  setPlaceholder();
  mq.addEventListener("change", setPlaceholder);

  const setMsg = (text, type = "") => {
    msg.textContent = text;
    msg.className = "scan-msg " + type;
  };

  input.addEventListener("input", () => {
    wrap.classList.remove("invalid");
    if (!msg.classList.contains("ok")) setMsg("");
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = input.value.trim();

    if (!pattern.test(value)) {
      wrap.classList.add("invalid");
      setMsg("Enter a valid IP address (192.168.1.100), range (192.168.1.0/24) or hostname (example.com).", "error");
      input.focus();
      return;
    }
    startScan(value);
  });

  // المسح الحقيقي: POST /api/scan وبعدها صفحة النتائج بتقرأ نفس الرد من الـ sessionStorage
  const API = "/api/scan";
  const STORAGE_KEY = "netguard:lastScan";

  function startScan(target) {
    const steps = [
      "Discovering hosts…",
      "Identifying services…",
      "Running ML analysis…",
      "Matching CVEs from NVD…",
      "Building report…",
    ];
    let i = 0;

    btn.disabled = true;
    label.textContent = "Scanning…";
    progress.hidden = false;
    bar.style.width = "0";
    setMsg(`${steps[0]} (${target})`);

    // شريط تقدّم شكلي بس، الشغل الحقيقي هو الـ POST اللي تحت
    const timer = setInterval(() => {
      if (i < steps.length - 1) {
        i++;
        bar.style.width = `${(i / steps.length) * 100}%`;
        setMsg(`${steps[i]} (${target})`);
      }
    }, 900);

    const finish = (ok, message) => {
      clearInterval(timer);
      btn.disabled = false;
      label.textContent = "Start Scan";
      bar.style.width = "100%";
      setMsg(message, ok ? "ok" : "error");
      if (ok) {
        setTimeout(() => { progress.hidden = true; window.location.href = "results.html?target=" + encodeURIComponent(target); }, 700);
      } else {
        setTimeout(() => { progress.hidden = true; bar.style.width = "0"; }, 1800);
      }
    };

    fetch(API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    })
      .then(async (response) => {
        if (!response.ok) {
          // Show the reason the API gave (403 for a blocked target, 429 for a scan already
          // running, 503 for a missing model) instead of blaming the server for being down.
          let detail = null;
          try {
            const body = await response.json();
            if (body && body.error) detail = body.error;
          } catch (ignored) {
            /* no JSON body: fall back to the status */
          }
          const failure = new Error(detail || "HTTP " + response.status);
          failure.serverMessage = detail || "The server answered HTTP " + response.status + ".";
          throw failure;
        }
        return response.json();
      })
      .then((data) => {
        try { sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ target, data })); } catch (error) { /* التخزين ممتلئ، صفحة النتائج هتعمل scan لوحدها */ }
        finish(true, `Scan complete for ${target}. Report is ready.`);
      })
      .catch((error) => {
        console.error("scan failed", error);
        finish(false, (error && error.serverMessage) || "The scan could not reach the backend. Make sure the .NET app is running.");
      });
  }
})();
