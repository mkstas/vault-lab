const TOKEN_KEY = "vault.access_token";

const loginBlock = document.getElementById("login-block");
const adminBlock = document.getElementById("admin-block");
const loginForm = document.getElementById("login-form");
const loginError = document.getElementById("login-error");
const adminError = document.getElementById("admin-error");
const clientsTbody = document.querySelector("#clients-table tbody");
const createClientBtn = document.getElementById("create-client-btn");
const logoutBtn = document.getElementById("logout-btn");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");

const getToken = () => localStorage.getItem(TOKEN_KEY);
const setToken = (token) => localStorage.setItem(TOKEN_KEY, token);
const clearToken = () => localStorage.removeItem(TOKEN_KEY);

function formatDetail(detail) {
  if (!detail) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((e) => e.msg || JSON.stringify(e)).join("; ");
  }
  return String(detail);
}

function setError(el, message) {
  if (!el) return;
  el.textContent = message || "";
  el.classList.toggle("hidden", !message);
}

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const data = await res.json().catch(() => ({}));

  if (!res.ok) {
    throw new Error(formatDetail(data.detail) || `HTTP ${res.status}`);
  }

  return data;
}

async function gql(query, variables = {}) {
  const headers = { "Content-Type": "application/json" };
  const token = getToken();

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch("/graphql", {
    method: "POST",
    headers,
    body: JSON.stringify({ query, variables }),
  });

  const data = await res.json();

  if (data.errors && data.errors.length) {
    throw new Error(data.errors.map((e) => e.message).join("; "));
  }

  return data.data;
}

function showLogin() {
  loginBlock.classList.remove("hidden");
  adminBlock.classList.add("hidden");
  setError(loginError, null);
  setError(adminError, null);
}

function showAdmin() {
  loginBlock.classList.add("hidden");
  adminBlock.classList.remove("hidden");
}

function renderClients(clients) {
  if (!clientsTbody) return;
  clientsTbody.innerHTML = "";

  if (clients.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.textContent = "Пока нет ни одного клиента";
    tr.appendChild(td);
    clientsTbody.appendChild(tr);
    return;
  }

  for (const c of clients) {
    const tr = document.createElement("tr");
    const createdAt = c.createdAt
      ? new Date(c.createdAt).toLocaleString()
      : "—";

    for (const value of [
      c.id,
      c.clientId,
      c.name,
      c.isConfidential ? "yes" : "no",
      createdAt,
    ]) {
      const td = document.createElement("td");
      td.textContent = value;
      tr.appendChild(td);
    }

    clientsTbody.appendChild(tr);
  }
}

async function loadClients() {
  setError(adminError, null);

  try {
    const data = await gql(`
      query {
        clients { id clientId name isConfidential createdAt }
      }
    `);

    if (createClientBtn) {
      createClientBtn.classList.remove("hidden");
    }

    renderClients(data.clients);
  } catch (err) {
    if (err.message.includes("Admin only")) {
      if (createClientBtn) {
        createClientBtn.classList.add("hidden");
      }
      renderClients([]);
      setError(adminError, "У вас нет прав администратора.");
    } else {
      setError(adminError, err.message);
    }
  }
}

if (loginForm) {
  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(loginError, null);

    const email = emailInput.value.trim();
    const password = passwordInput.value;

    try {
      const data = await api("/auth/login", { email, password });
      setToken(data.access_token);
      showAdmin();
      await loadClients();
    } catch (err) {
      setError(loginError, err.message);
    }
  });
}

if (logoutBtn) {
  logoutBtn.addEventListener("click", () => {
    clearToken();

    if (clientsTbody) {
      clientsTbody.innerHTML = "";
    }

    if (createClientBtn) {
      createClientBtn.classList.remove("hidden");
    }

    showLogin();
  });
}

if (createClientBtn) {
  createClientBtn.addEventListener("click", async () => {
    const name = prompt("Название клиента:");
    if (!name) return;

    const isConfidential = confirm("Сделать клиент конфиденциальным?");
    setError(adminError, null);

    try {
      await gql(
        `mutation CreateClient($name: String!, $isConfidential: Boolean!) {
          createClient(name: $name, isConfidential: $isConfidential) {
            id clientId name isConfidential createdAt
          }
        }`,
        { name, isConfidential },
      );
      await loadClients();
    } catch (err) {
      setError(adminError, err.message);
    }
  });
}

async function init() {
  if (!getToken()) {
    showLogin();
    return;
  }

  showAdmin();
  await loadClients();
}

init();
