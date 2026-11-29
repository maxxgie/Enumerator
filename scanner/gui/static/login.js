(() => {
  const btn = document.getElementById("submit");
  const err = document.getElementById("error");
  const setup = !!document.getElementById("email");
  btn.onclick = async () => {
    err.textContent = "";
    const body = {
      username: document.getElementById("username").value,
      password: document.getElementById("password").value
    };
    if (setup) body.email = document.getElementById("email").value;
    const totp = document.getElementById("totp");
    if (totp && totp.value) body.totp = totp.value;
    try {
      const res = await fetch(setup ? "/gui/api/setup" : "/gui/api/login", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || "Sign-in failed");
      location.href = "/gui";
    } catch (e) {
      err.textContent = e.message;
    }
  };
  document.getElementById("password").addEventListener("keydown", (e) => {
    if (e.key === "Enter") btn.click();
  });
})();