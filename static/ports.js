document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("port-scan-form");
  const status = document.getElementById("live-scan-status");
  const message = document.getElementById("live-scan-message");
  const progress = document.getElementById("live-scan-progress");
  const results = document.getElementById("live-scan-results");
  const rows = document.getElementById("live-scan-rows");

  if (!form || !status || !message || !progress || !results || !rows) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button[type='submit']");
    button.disabled = true;
    status.hidden = false;
    results.hidden = true;
    rows.replaceChildren();
    progress.value = 0;
    progress.max = 1;
    message.textContent = "Starting authorized port check…";

    try {
      const response = await fetch(form.dataset.streamUrl, {
        method: "POST",
        body: new FormData(form),
        headers: { Accept: "application/x-ndjson" },
      });

      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.error || "The scan could not be started.");
      }
      if (!response.body) throw new Error("Live progress is unavailable in this browser.");

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let completed = false;

      while (true) {
        const { value, done } = await reader.read();
        buffer += decoder.decode(value || new Uint8Array(), { stream: !done });
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop();

        for (const line of lines) {
          if (!line) continue;
          const update = JSON.parse(line);
          if (update.type === "error") throw new Error(update.message);
          if (update.type === "progress") {
            progress.max = update.total;
            progress.value = update.completed;
            message.textContent = `Checked ${update.completed} of ${update.total} ports…`;
            results.hidden = false;

            const row = document.createElement("tr");
            for (const value of [
              update.result.port,
              update.result.open ? "Open" : "Closed",
              update.result.service,
            ]) {
              const cell = document.createElement("td");
              cell.textContent = String(value);
              row.appendChild(cell);
            }
            rows.appendChild(row);
          }
          if (update.type === "complete") {
            completed = true;
            message.textContent = `Scan complete. ${update.open_ports} open port(s) found.`;
          }
        }

        if (done) break;
      }

      if (buffer.trim()) {
        const update = JSON.parse(buffer);
        if (update.type === "error") throw new Error(update.message);
        if (update.type === "complete") {
          completed = true;
          message.textContent = `Scan complete. ${update.open_ports} open port(s) found.`;
        }
      }
      if (!completed) throw new Error("The scan ended before a completion result arrived.");
    } catch (error) {
      message.textContent = `Scan failed: ${error.message}`;
      status.classList.add("alert", "error");
    } finally {
      button.disabled = false;
    }
  });
});
