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
    td.colSpan = 8;
    td.textContent = "Пока нет клиентов";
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
      (c.scopes || []).join(" "),
      (c.grantTypes || []).join(" "),
      c.isActive ? "yes" : "no",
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
        clients {
          id clientId name isConfidential scopes grantTypes isActive createdAt
        }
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

    const isConfidential = confirm("Сделать клиента конфиденциальным?");

    const scopesInput = prompt(
      "Разрешённые scopes (через пробел):",
      "openid profile email",
    );
    if (scopesInput === null) return;

    const grantsInput = prompt(
      "Разрешённые grant types (через пробел):",
      "authorization_code refresh_token",
    );
    if (grantsInput === null) return;

    const redirectsInput = prompt(
      "Redirect URI (через пробел, можно оставить пустым):",
      "",
    );
    if (redirectsInput === null) return;

    const scopes = scopesInput.split(/\s+/).filter(Boolean);
    const grantTypes = grantsInput.split(/\s+/).filter(Boolean);
    const redirectUris = redirectsInput.split(/\s+/).filter(Boolean);

    setError(adminError, null);

    try {
      const data = await gql(
        `mutation CreateClient(
          $name: String!
          $isConfidential: Boolean!
          $scopes: [String!]
          $grantTypes: [String!]
          $redirectUris: [String!]
        ) {
          createClient(
            name: $name
            isConfidential: $isConfidential
            scopes: $scopes
            grantTypes: $grantTypes
            redirectUris: $redirectUris
          ) {
            id clientId name isConfidential scopes grantTypes isActive
            createdAt clientSecret
          }
        }`,
        { name, isConfidential, scopes, grantTypes, redirectUris },
      );

      if (data.createClient.clientSecret) {
        alert(
          "Client secret (показывается один раз):\n\n" +
            data.createClient.clientSecret,
        );
      }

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
