// Pathos — client behaviour. No framework, no inline script (strict CSP),
// and no innerHTML: every dynamic node is built with the DOM API.
(function () {
  "use strict";

  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  var CSRF = csrfMeta ? csrfMeta.getAttribute("content") : "";

  var TRIAGE = {
    to_mitigate: "À mitiger",
    mitigated: "Atténué",
    false_positive: "Faux positif",
    not_exploitable: "Non exploitable",
    accepted: "Accepté"
  };

  // ── helpers ──────────────────────────────────────────────────────────
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "text") node.textContent = v;
      else if (k === "class") node.className = v;
      else node.setAttribute(k, v === true ? "" : v);
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function api(method, url, body) {
    var headers = { Accept: "application/json" };
    if (method !== "GET") headers["X-CSRF-Token"] = CSRF;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    return fetch(url, {
      method: method,
      headers: headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (resp) {
      if (resp.status === 401) {
        window.location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
        throw new Error("session expirée");
      }
      var type = resp.headers.get("content-type") || "";
      var parse = type.indexOf("json") >= 0 ? resp.json() : Promise.resolve(null);
      return parse.then(function (data) {
        if (!resp.ok) {
          var err = new Error((data && data.error) || "HTTP " + resp.status);
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  var toastTimer = null;
  function toast(message, kind) {
    var box = document.getElementById("toast");
    if (!box) return;
    box.textContent = message;
    box.className = "toast " + (kind || "");
    box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { box.hidden = true; }, 4200);
  }

  function sevClass(s) {
    return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].indexOf(s) >= 0 ? s.toLowerCase() : "untriaged";
  }

  function fmtDate(value) {
    if (!value) return "—";
    var d = new Date(value);
    if (isNaN(d.getTime())) return value;
    return d.toISOString().slice(0, 16).replace("T", " ");
  }

  // ── bars (widths set through CSSOM: allowed by the CSP) ──────────────
  function applyBars() {
    document.querySelectorAll("[data-pct]").forEach(function (node) {
      var pct = parseFloat(node.getAttribute("data-pct")) || 0;
      if (node.classList.contains("seg")) node.style.flexGrow = String(pct);
      else node.style.width = pct + "%";
    });
  }

  // ── theme / session ──────────────────────────────────────────────────
  function toggleTheme() {
    var root = document.documentElement;
    var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("pathos-theme", next); } catch (e) { /* ignore */ }
  }

  // ── organisation: members and profiles ───────────────────────────────
  function initOrg() {
    document.querySelectorAll('select[data-action="member-profile"]').forEach(function (select) {
      var id = select.closest("tr").getAttribute("data-member");
      var before = select.value;
      select.addEventListener("change", function () {
        api("PUT", "/api/v1/org/members/" + id, { profile: Number(select.value) })
          .then(function () { before = select.value; toast("Profil changé.", "ok"); })
          .catch(function (e) { select.value = before; toast(e.message, "danger"); });
      });
    });
    document.querySelectorAll('[data-action="member-remove"], [data-action="profile-delete"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var member = button.getAttribute("data-action") === "member-remove";
        var row = button.closest("tr");
        var name = button.getAttribute("data-name");
        if (!window.confirm(member ? "Retirer « " + name + " » de l'organisation ?" : "Supprimer le profil « " + name + " » ?")) return;
        var url = member ? "/api/v1/org/members/" + row.getAttribute("data-member")
                         : "/api/v1/org/profiles/" + row.getAttribute("data-profile");
        button.disabled = true;
        api("DELETE", url).then(function () { reloadSoon(member ? "Membre retiré." : "Profil supprimé."); })
          .catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
      });
    });
    var member = document.querySelector('form[data-form="new-member"]');
    if (member) {
      member.addEventListener("submit", function (event) {
        event.preventDefault();
        api("POST", "/api/v1/org/members", {
          username: member.elements.username.value.trim(),
          profile: Number(member.elements.profile.value)
        }).then(function () { reloadSoon("Membre ajouté."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
    var profile = document.querySelector('form[data-form="new-profile"]');
    if (profile) {
      profile.addEventListener("submit", function (event) {
        event.preventDefault();
        var body = { name: profile.elements.name.value.trim() };
        ["vulns", "code", "scans", "connectors", "machines", "applications", "org_admin"].forEach(function (d) {
          body[d] = Number(profile.elements[d].value);
        });
        api("POST", "/api/v1/org/profiles", body).then(function () { reloadSoon("Profil créé."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  function initEntities() {
    document.querySelectorAll('[data-action="entity-delete"], [data-action="asset-attach"], [data-action="asset-detach"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var action = button.getAttribute("data-action");
        var id = Number(button.closest("tr").getAttribute("data-entity"));
        var call;
        if (action === "entity-delete") {
          if (!window.confirm("Supprimer l'entité « " + button.getAttribute("data-name") + " » ?")) return;
          call = api("DELETE", "/api/v1/org/entities/" + id).then(function () { reloadSoon("Entité supprimée."); });
        } else if (action === "asset-attach") {
          var key = window.prompt("Dépôt d'images à rattacher (acme/api, ou acme/* pour un préfixe) :");
          if (!key || !key.trim()) return;
          call = api("POST", "/api/v1/org/assets", { kind: "repository", key: key.trim(), entity: id })
            .then(function () { reloadSoon("Dépôt rattaché."); });
        } else {
          call = api("POST", "/api/v1/org/assets", { kind: button.getAttribute("data-kind"), key: button.getAttribute("data-key") })
            .then(function () { reloadSoon("Dépôt détaché."); });
        }
        button.disabled = true;
        call.catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
      });
    });
    var form = document.querySelector('form[data-form="new-entity"]');
    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var parent = form.elements.parent.value;
        api("POST", "/api/v1/org/entities", {
          name: form.elements.name.value.trim(),
          kind: form.elements.kind.value.trim(),
          parent: parent ? Number(parent) : null
        }).then(function () { reloadSoon("Entité créée."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  function initDirectories() {
    ["ldap", "oidc"].forEach(function (kind) {
      var form = document.querySelector('form[data-form="directory-' + kind + '"]');
      if (!form) return;
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var config = {};
        Array.prototype.forEach.call(form.elements, function (el) {
          if (!el.name || el.name === "secret") return;
          config[el.name] = el.type === "checkbox" ? el.checked : el.value.trim();
        });
        api("PUT", "/api/v1/org/directory/" + kind, { config: config, secret: form.elements.secret.value })
          .then(function () { form.elements.secret.value = ""; reloadSoon("Annuaire enregistré."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    });
    document.querySelectorAll('[data-action="directory-delete"]').forEach(function (button) {
      button.addEventListener("click", function () {
        if (!window.confirm("Supprimer cet annuaire ? Ses membres ne pourront plus se connecter.")) return;
        api("DELETE", "/api/v1/org/directory/" + button.getAttribute("data-kind"))
          .then(function () { reloadSoon("Annuaire supprimé."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var test = document.querySelector('[data-action="ldap-test"]');
    if (test) {
      test.addEventListener("click", function () {
        var who = window.prompt("Identifiant d'un compte de l'annuaire (aucun mot de passe n'est demandé) :");
        if (!who || !who.trim()) return;
        test.disabled = true;
        api("POST", "/api/v1/org/directory/ldap/test", { username: who.trim() })
          .then(function (r) {
            toast("Trouvé : " + r.dn + " — " + r.groups.length + " groupe(s), " + r.profiles + " profil(s) attribué(s).",
              r.profiles > 0 ? "ok" : "warn");
          })
          .catch(function (e) { toast(e.message, "danger"); })
          .finally(function () { test.disabled = false; });
      });
    }
    document.querySelectorAll('[data-action="mapping-delete"]').forEach(function (button) {
      button.addEventListener("click", function () {
        api("DELETE", "/api/v1/org/mappings/" + button.closest("tr").getAttribute("data-mapping"))
          .then(function () { reloadSoon("Correspondance supprimée."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var mapping = document.querySelector('form[data-form="new-mapping"]');
    if (mapping) {
      mapping.addEventListener("submit", function (event) {
        event.preventDefault();
        var entity = mapping.elements.entity.value;
        api("POST", "/api/v1/org/mappings", {
          kind: mapping.elements.kind.value,
          group: mapping.elements.group.value.trim(),
          profile: Number(mapping.elements.profile.value),
          entity: entity ? Number(entity) : null
        }).then(function () { reloadSoon("Correspondance ajoutée."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  function initPlatform() {
    document.querySelectorAll('[data-action^="org-"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var row = button.closest("tr");
        var id = row.getAttribute("data-org");
        var name = row.getAttribute("data-name");
        var action = button.getAttribute("data-action");
        var call;
        if (action === "org-rename") {
          var renamed = window.prompt("Nouveau nom de « " + name + " » :", name);
          if (!renamed || renamed.trim() === name) return;
          call = api("PUT", "/api/v1/platform/orgs/" + id, { name: renamed.trim() });
        } else if (action === "org-suspend" || action === "org-activate") {
          var active = action === "org-activate";
          if (!active && !window.confirm("Suspendre « " + name + " » ? Ses membres sont déconnectés et ses scans planifiés s'arrêtent.")) return;
          call = api("PUT", "/api/v1/platform/orgs/" + id, { active: active });
        } else {
          var typed = window.prompt("Suppression définitive de « " + name + " » et de toutes ses données.\nSaisissez son nom pour confirmer :");
          if (!typed) return;
          call = api("DELETE", "/api/v1/platform/orgs/" + id, { confirm: typed });
        }
        button.disabled = true;
        call.then(function () { reloadSoon("Organisation mise à jour."); })
          .catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
      });
    });
    var form = document.querySelector('form[data-form="new-org"]');
    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        api("POST", "/api/v1/platform/orgs", {
          name: form.elements.name.value.trim(),
          slug: form.elements.slug.value.trim(),
          admin: form.elements.admin.value.trim()
        }).then(function () { reloadSoon("Organisation créée."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  function initAudit() {
    var button = document.querySelector('[data-action="audit-verify"]');
    if (!button) return;
    button.addEventListener("click", function () {
      button.disabled = true;
      api("POST", "/api/v1/audit/verify?chain=" + encodeURIComponent(button.getAttribute("data-chain")))
        .then(function (r) {
          if (r.fault) toast("Chaîne ROMPUE à la ligne " + r.fault.seq + " : " + r.fault.reason, "danger");
          else toast("Chaîne intacte : " + r.checked + " ligne(s) vérifiées.", "ok");
        })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  function initSources() {
    document.querySelectorAll('[data-action^="source-"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var row = button.closest("tr");
        var id = row.getAttribute("data-source");
        var action = button.getAttribute("data-action");
        var call;
        if (action === "source-save") {
          call = api("PUT", "/api/v1/sources/" + encodeURIComponent(id), {
            enabled: row.querySelector('input[name="enabled"]').checked,
            mirror: row.querySelector('input[name="mirror"]').value.trim()
          }).then(function () { toast("Source enregistrée.", "ok"); });
        } else if (action === "source-test") {
          var purl = window.prompt("Composant à vérifier (Package URL avec version) :", "pkg:npm/lodash@4.17.20");
          if (!purl) return;
          call = api("POST", "/api/v1/sources/" + encodeURIComponent(id) + "/test", { purl: purl.trim() })
            .then(function (r) { toast(r.ids.length ? r.ids.length + " avis : " + r.ids.slice(0, 5).join(", ") : "Aucun avis pour ce composant.", "ok"); });
        } else {
          if (!window.confirm("Retirer la source « " + id + " » ?")) return;
          call = api("DELETE", "/api/v1/platform/providers/" + encodeURIComponent(id)).then(function () { reloadSoon("Source retirée."); });
        }
        button.disabled = true;
        call.catch(function (e) { toast(e.message, "danger"); }).finally(function () { button.disabled = false; });
      });
    });
    var form = document.querySelector('form[data-form="new-source"]');
    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        api("POST", "/api/v1/platform/providers", { yaml: form.elements.yaml.value })
          .then(function () { reloadSoon("Source ajoutée."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  function initTokens() {
    document.querySelectorAll('[data-action="token-revoke"]').forEach(function (button) {
      button.addEventListener("click", function () {
        if (!window.confirm("Révoquer le jeton « " + button.getAttribute("data-name") + " » ? Les appels qui l'utilisent seront refusés.")) return;
        api("DELETE", "/api/v1/org/tokens/" + button.closest("tr").getAttribute("data-token"))
          .then(function () { reloadSoon("Jeton révoqué."); })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var form = document.querySelector('form[data-form="new-token"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var scopes = Array.prototype.filter.call(form.querySelectorAll('input[name="scope"]'), function (c) { return c.checked; })
        .map(function (c) { return c.value; });
      api("POST", "/api/v1/org/tokens", { name: form.elements.name.value.trim(), scopes: scopes, expires: form.elements.expires.value })
        .then(function (r) {
          window.prompt("Copiez ce jeton maintenant : il ne sera plus affiché.", r.token);
          window.location.reload();
        })
        .catch(function (e) { toast(e.message, "danger"); });
    });
  }

  function initDashboard() {
    document.querySelectorAll('[data-action^="kpi-"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var id = button.closest("[data-kpi]").getAttribute("data-kpi");
        var action = button.getAttribute("data-action");
        var call = action === "kpi-remove"
          ? api("DELETE", "/api/v1/kpis/" + id)
          : api("POST", "/api/v1/kpis/" + id + "/move", { up: action === "kpi-up" });
        call.then(function () { window.location.reload(); }).catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var kpi = document.querySelector('form[data-form="new-kpi"]');
    if (kpi) {
      kpi.addEventListener("submit", function (event) {
        event.preventDefault();
        var target = kpi.elements.target.value;
        api("POST", "/api/v1/kpis", {
          name: kpi.elements.name.value.trim(),
          metric: kpi.elements.metric.value,
          severity: kpi.elements.severity.value,
          label: kpi.elements.label.value.trim(),
          target: target === "" ? null : Number(target),
          lower_is_better: kpi.elements.lower.value === "1"
        }).then(function () { window.location.reload(); }).catch(function (e) { toast(e.message, "danger"); });
      });
    }
    document.querySelectorAll('[data-action="label-remove"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var row = button.closest("tr");
        api("DELETE", "/api/v1/labels", { kind: row.getAttribute("data-kind"), asset: row.getAttribute("data-asset"), key: row.getAttribute("data-key") })
          .then(function () { reloadSoon("Étiquette retirée."); }).catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var label = document.querySelector('form[data-form="new-label"]');
    if (label) {
      label.addEventListener("submit", function (event) {
        event.preventDefault();
        api("POST", "/api/v1/labels", {
          kind: label.elements.kind.value, asset: label.elements.asset.value.trim(),
          key: label.elements.key.value.trim(), value: label.elements.value.value.trim()
        }).then(function () { reloadSoon("Étiquette posée."); }).catch(function (e) { toast(e.message, "danger"); });
      });
    }
  }

  // Diagrams (pre.mermaid: machines page, Markdown of the repositories). One that does not
  // parse keeps its source, with Mermaid's message under it.
  function initDiagrams() {
    var nodes = document.querySelectorAll("pre.mermaid");
    if (!nodes.length || !window.mermaid) return;
    var dark = document.documentElement.getAttribute("data-theme") !== "light";
    window.mermaid.initialize({ startOnLoad: false, securityLevel: "strict", theme: dark ? "dark" : "neutral" });
    Array.prototype.forEach.call(nodes, function (node) {
      var source = node.textContent;
      node.setAttribute("data-source", source);
      window.mermaid.run({ nodes: [node], suppressErrors: false }).catch(function (e) {
        node.textContent = source;
        node.removeAttribute("data-processed");
        var note = document.createElement("p");
        note.className = "hint";
        note.textContent = "Schéma Mermaid illisible : " + String((e && e.message) || e).split("\n")[0];
        node.insertAdjacentElement("afterend", note);
      });
    });
  }

  function initMachines() {
    var diagram = document.getElementById("machines-diagram");
    if (diagram) {
      var copy = document.querySelector('[data-action="diagram-copy"]');
      if (copy) copy.addEventListener("click", function () {
        var source = diagram.getAttribute("data-source") || diagram.textContent;
        navigator.clipboard.writeText(source).then(function () { toast("Source Mermaid copié.", "ok"); });
      });
    }
    var discover = document.querySelector('form[data-form="discover"]');
    if (discover) discover.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = discover.querySelector("button");
      button.disabled = true;
      toast("Balayage en cours…");
      api("POST", "/api/v1/machines/discover", { range: discover.elements.range.value.trim() })
        .then(function (r) { reloadSoon(r.result.range + " : " + r.result.found + " machine(s), " + r.result.added + " nouvelle(s)."); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
    var add = document.querySelector('form[data-form="new-machine"]');
    if (add) add.addEventListener("submit", function (event) {
      event.preventDefault();
      api("POST", "/api/v1/machines", { name: add.elements.name.value.trim(), address: add.elements.address.value.trim(), description: add.elements.description.value.trim() })
        .then(function () { reloadSoon("Machine ajoutée."); }).catch(function (e) { toast(e.message, "danger"); });
    });
    var account = document.querySelector('form[data-form="new-account"]');
    if (account) account.addEventListener("submit", function (event) {
      event.preventDefault();
      api("POST", "/api/v1/machine-accounts", {
        name: account.elements.name.value.trim(), username: account.elements.username.value.trim(),
        kind: account.elements.kind.value, secret: account.elements.secret.value
      }).then(function (r) {
        account.elements.secret.value = "";
        if (r.result && r.result.public_key) window.prompt("Clé publique à ajouter au authorized_keys des machines :", r.result.public_key);
        window.location.reload();
      }).catch(function (e) { toast(e.message, "danger"); });
    });
    document.querySelectorAll('[data-action="account-delete"]').forEach(function (button) {
      button.addEventListener("click", function () {
        if (!window.confirm("Supprimer le compte « " + button.getAttribute("data-name") + " » ? Les machines qui l'utilisent n'auront plus d'accès.")) return;
        api("DELETE", "/api/v1/machine-accounts/" + button.closest("tr").getAttribute("data-account"))
          .then(function () { reloadSoon("Compte supprimé."); }).catch(function (e) { toast(e.message, "danger"); });
      });
    });
    var form = document.querySelector('form[data-form="machine"]');
    var id = form ? form.getAttribute("data-machine") : null;
    if (form) form.addEventListener("submit", function (event) {
      event.preventDefault();
      var acc = form.elements.account.value;
      api("PUT", "/api/v1/machines/" + id, {
        name: form.elements.name.value.trim(), description: form.elements.description.value.trim(),
        account: acc ? Number(acc) : null, ssh_port: Number(form.elements.ssh_port.value || 22)
      }).then(function () { reloadSoon("Machine enregistrée."); }).catch(function (e) { toast(e.message, "danger"); });
    });
    document.querySelectorAll('[data-action="machine-scan"], [data-action="machine-forget"], [data-action="machine-delete"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var target = id || button.closest("[data-machine]").getAttribute("data-machine");
        var action = button.getAttribute("data-action");
        var call;
        if (action === "machine-scan") call = api("POST", "/api/v1/machines/" + target + "/scan").then(function () { reloadSoon("Scan lancé : rechargez dans un moment."); });
        else if (action === "machine-forget") {
          if (!window.confirm("Oublier la clé d'hôte ? La prochaine connexion épinglera la clé présentée.")) return;
          call = api("POST", "/api/v1/machines/" + target + "/forget-key").then(function () { reloadSoon("Clé oubliée."); });
        } else {
          if (!window.confirm("Supprimer cette machine et ses relevés ?")) return;
          call = api("DELETE", "/api/v1/machines/" + target).then(function () { window.location.assign("/machines"); });
        }
        button.disabled = true;
        call.catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
      });
    });
  }

  // ── applications (spec 027) ──────────────────────────────────────────
  function applicationBody(form) {
    var importance = form.elements.importance.value;
    return {
      name: form.elements.name.value.trim(),
      description: form.elements.description.value.trim(),
      importance: importance ? Number(importance) : null,
      exposure: form.elements.exposure.value || null
    };
  }

  function initApplications() {
    var create = document.querySelector('form[data-form="new-application"]');
    if (create) create.addEventListener("submit", function (event) {
      event.preventDefault();
      api("POST", "/api/v1/applications", applicationBody(create))
        .then(function (r) { window.location.assign("/applications/" + r.result.id); })
        .catch(function (e) { toast(e.message, "danger"); });
    });
    var form = document.querySelector('form[data-form="application"]');
    var id = form ? form.getAttribute("data-application") : null;
    if (form) form.addEventListener("submit", function (event) {
      event.preventDefault();
      api("PUT", "/api/v1/applications/" + id, applicationBody(form))
        .then(function () { reloadSoon("Application enregistrée."); })
        .catch(function (e) { toast(e.status === 404 ? "Cette application a été supprimée entre-temps." : e.message, "danger"); });
    });
    var remove = document.querySelector('[data-action="application-delete"]');
    if (remove) remove.addEventListener("click", function () {
      if (!window.confirm("Supprimer l'application « " + remove.getAttribute("data-name") + " » ? Ses liens disparaissent ; les valeurs saisies sur ses éléments restent.")) return;
      remove.disabled = true;
      api("DELETE", "/api/v1/applications/" + id)
        .then(function () { window.location.assign("/applications"); })
        .catch(function (e) { toast(e.message, "danger"); remove.disabled = false; });
    });
    var link = document.querySelector('form[data-form="application-link"]');
    if (link) {
      var list = document.getElementById("application-candidates");
      var timer = null;
      var refresh = function () {
        clearTimeout(timer);
        timer = setTimeout(function () {
          var url = "/api/v1/applications/candidates?level=" + encodeURIComponent(link.elements.level.value) +
            "&q=" + encodeURIComponent(link.elements.key.value.trim());
          api("GET", url).then(function (r) {
            while (list.firstChild) list.removeChild(list.firstChild);
            (r.result || []).forEach(function (c) { list.appendChild(el("option", { value: c.key, label: c.label })); });
          }).catch(function () { /* the selector stays usable by hand */ });
        }, 200);
      };
      link.elements.key.addEventListener("input", refresh);
      link.elements.key.addEventListener("focus", refresh);
      link.elements.level.addEventListener("change", function () { link.elements.key.value = ""; refresh(); });
      link.addEventListener("submit", function (event) {
        event.preventDefault();
        var target = link.getAttribute("data-application");
        api("POST", "/api/v1/applications/" + target + "/links", { level: link.elements.level.value, key: link.elements.key.value.trim() })
          .then(function (r) {
            if (r.result && r.result.warning) window.alert("Rattaché. Attention : " + r.result.warning);
            reloadSoon("Élément rattaché.");
          })
          .catch(function (e) { toast(e.message, "danger"); });
      });
    }
    document.querySelectorAll('[data-action="application-unlink"]').forEach(function (button) {
      button.addEventListener("click", function () {
        var level = button.getAttribute("data-level");
        var key = button.getAttribute("data-key");
        if (!window.confirm("Détacher « " + key + " » de cette application ? Ses éléments n'en hériteront plus.")) return;
        button.disabled = true;
        api("DELETE", "/api/v1/applications/" + id + "/links/" + encodeURIComponent(level) + "/" + encodeURIComponent(key))
          .then(function () { reloadSoon("Élément détaché."); })
          .catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
      });
    });
  }

  // ── values entered on an element (027 FR-015) ───────────────────────────
  var EXPOSURES = [
    ["internet", "Internet"], ["internet_restreint", "Internet restreint"], ["intranet", "Intranet"],
    ["reseau_restreint", "Réseau restreint"], ["air_gap", "Air gap"]
  ];

  function initOverrides() {
    document.querySelectorAll('[data-action="context-override"]').forEach(function (button) {
      button.addEventListener("click", function (event) {
        // Inside a <summary>: the tree stays as it is.
        event.preventDefault();
        var next = button.nextElementSibling;
        if (next && next.getAttribute("data-form") === "context-override") { next.remove(); return; }
        var own = button.getAttribute("data-own") === "true";
        var inherit = own ? "Non renseignée (défaut de l'organisation)" : "Héritée";
        var importance = el("select", { name: "importance", "aria-label": "Importance" }, [el("option", { value: "", text: inherit })]);
        for (var i = 1; i <= 10; i++) importance.appendChild(el("option", { value: String(i), text: String(i) }));
        importance.value = button.getAttribute("data-importance") || "";
        var exposure = el("select", { name: "exposure", "aria-label": "Exposition" }, [el("option", { value: "", text: inherit })]);
        EXPOSURES.forEach(function (e) { exposure.appendChild(el("option", { value: e[0], text: e[1] })); });
        exposure.value = button.getAttribute("data-exposure") || "";
        var save = el("button", { type: "button", class: "small primary", text: "Enregistrer" });
        var cancel = el("button", { type: "button", class: "small", text: "Annuler" });
        // A <span>, not a <form>: it may sit inside a <summary>, which takes phrasing content only.
        var box = el("span", { class: "inline-form", "data-form": "context-override" },
          [" Importance ", importance, " Exposition ", exposure, " ", save, " ", cancel]);
        button.insertAdjacentElement("afterend", box);
        cancel.addEventListener("click", function (e) { e.preventDefault(); box.remove(); });
        save.addEventListener("click", function (e) {
          e.preventDefault();
          save.disabled = true;
          var url = "/api/v1/context/" + encodeURIComponent(button.getAttribute("data-level")) + "/" +
            encodeURIComponent(button.getAttribute("data-key"));
          api("PUT", url, { importance: importance.value ? Number(importance.value) : null, exposure: exposure.value || null })
            .then(function () {
              reloadSoon((own ? "Valeurs propres de " : "Surcharge de ") + button.getAttribute("data-label") + " enregistrée.");
            })
            .catch(function (err) { toast(err.message, "danger"); save.disabled = false; });
        });
        importance.focus();
      });
    });
  }

  function initContextDefaults() {
    var form = document.querySelector('form[data-form="context-defaults"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      api("PUT", "/api/v1/org/context-defaults", {
        importance: Number(form.elements.importance.value),
        exposure: form.elements.exposure.value
      })
        .then(function () { reloadSoon("Classification par défaut enregistrée."); })
        .catch(function (e) { toast(e.message, "danger"); });
    });
  }

  function initRiskSettings() {
    var form = document.querySelector('form[data-form="risk-settings"]');
    if (!form) return;
    var box = form.querySelector("[data-risk-preview]");
    var timer = null;
    function checked(name) {
      var input = form.querySelector('input[name="' + name + '"]:checked');
      return input ? input.value : "";
    }
    function values() {
      var body = {
        formula: checked("formula"),
        importance_weight: form.elements.importance_weight.value,
        exposure_weight: form.elements.exposure_weight.value,
        coefficients: {},
        severity: checked("severity"),
        default_sort: checked("default_sort")
      };
      Array.prototype.forEach.call(form.querySelectorAll('input[name^="coefficients."]'), function (input) {
        body.coefficients[input.name.slice("coefficients.".length)] = input.value;
      });
      return body;
    }
    function number(v) {
      return String(Math.round(v * 10) / 10).replace(".", ",");
    }
    function cell(row, text, tag) {
      var td = document.createElement(tag || "td");
      td.textContent = text;
      row.appendChild(td);
      return td;
    }
    function render(cases) {
      var table = document.createElement("table");
      table.className = "data";
      var head = document.createElement("tr");
      ["Cas type", "CVSS", "Importance", "Exposition (coef.)", "I × C", "Score"].forEach(function (t) { cell(head, t, "th"); });
      var thead = document.createElement("thead");
      thead.appendChild(head);
      table.appendChild(thead);
      var tbody = document.createElement("tbody");
      cases.forEach(function (c) {
        var row = document.createElement("tr");
        cell(row, c.label);
        cell(row, c.severity + " " + number(c.cvss));
        cell(row, String(c.importance));
        cell(row, c.exposure_label + " (" + number(c.coefficient) + ")");
        cell(row, number(c.raw));
        cell(row, String(Math.round(c.score)));
        tbody.appendChild(row);
      });
      table.appendChild(tbody);
      box.replaceChildren(table);
    }
    function preview() {
      var v = values();
      var query = new URLSearchParams();
      ["formula", "importance_weight", "exposure_weight", "severity", "default_sort"].forEach(function (k) {
        if (v[k] !== "") query.set(k, v[k]);
      });
      Object.keys(v.coefficients).forEach(function (k) { query.set("coefficients." + k, v.coefficients[k]); });
      api("GET", "/api/v1/org/risk/preview?" + query.toString())
        .then(function (data) { render(data.result.cases); })
        .catch(function (e) {
          var p = document.createElement("p");
          p.className = "hint";
          p.textContent = "Aperçu impossible : " + e.message;
          box.replaceChildren(p);
        });
    }
    form.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(preview, 250);
    });
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      api("PUT", "/api/v1/org/risk", values())
        .then(function () { reloadSoon("Facteur de risque enregistré."); })
        .catch(function (e) { toast(e.message, "danger"); });
    });
    if (box) preview();
  }

  function initOrgSwitch() {
    var select = document.querySelector('select[data-action="switch-org"]');
    if (!select) return;
    select.addEventListener("change", function () {
      api("POST", "/api/v1/session/org", { org: Number(select.value) })
        .then(function () { window.location.assign("/"); })
        .catch(function (e) { toast(e.message, "danger"); });
    });
  }

  function logout() {
    api("POST", "/logout").catch(function () {}).then(function () {
      window.location.assign("/login");
    });
  }

  // ── triage ───────────────────────────────────────────────────────────
  function saveTriage(cve, status, note, select) {
    var request = status
      ? api("POST", "/api/v1/triage/" + encodeURIComponent(cve), { status: status, note: note || "" })
      : api("DELETE", "/api/v1/triage/" + encodeURIComponent(cve)).catch(function (e) {
          if (e.status === 404) return null;
          throw e;
        });
    if (select) select.disabled = true;
    return request
      .then(function () {
        toast(status ? cve + " : " + TRIAGE[status] : cve + " : retour en dette", "ok");
        if (select) select.className = "triage-select status-" + (status || "none");
      })
      .catch(function (e) {
        toast("Échec de l'enregistrement : " + e.message, "danger");
        throw e;
      })
      .finally(function () {
        if (select) select.disabled = false;
      });
  }

  function initTriageCells() {
    // Read-only profile: decisions shown, not editable (the server refuses them anyway).
    if (document.body.hasAttribute("data-readonly")) {
      document.querySelectorAll("td.triage-cell select, td.triage-cell input, [data-action^='triage']")
        .forEach(function (control) { control.disabled = true; });
      return;
    }
    document.querySelectorAll("td.triage-cell").forEach(function (cell) {
      var cve = cell.getAttribute("data-triage");
      var select = cell.querySelector("select");
      var note = cell.querySelector("input");
      select.addEventListener("change", function () {
        saveTriage(cve, select.value, note.value, select).catch(function () {});
      });
      note.addEventListener("change", function () {
        if (!select.value) {
          toast("Choisissez d'abord un statut de triage.", "warn");
          return;
        }
        saveTriage(cve, select.value, note.value, select).catch(function () {});
      });
    });
  }

  // ── drawer (CVE card) ────────────────────────────────────────────────
  var drawer = document.getElementById("drawer");
  var scrim = document.getElementById("drawer-scrim");
  var lastFocus = null;
  var activeRow = null;
  // Set once the card changed decisions: the table's counts are then stale.
  var tableStale = false;

  function closeDrawer() {
    if (!drawer || drawer.hidden) return;
    if (tableStale && document.querySelector("td.states-cell")) {
      window.location.reload();
      return;
    }
    drawer.hidden = true;
    if (scrim) scrim.hidden = true;
    document.body.classList.remove("drawer-open");
    if (activeRow) activeRow.classList.remove("active");
    if (lastFocus) lastFocus.focus();
  }

  // ── usage analysis (SonarQube sources + ast-grep) ───────────────────
  var usageTimer = null;
  var VERDICTS = {
    called: ["Fonction appelée", "st-danger"],
    called_unverified: ["Appel possible (import non vérifiable)", "st-warn"],
    imported: ["Importée", "st-danger"],
    declared_only: ["Déclarée, non importée", "st-warn"],
    not_found: ["Absente du code", "st-ok"],
    system: ["Paquet système de l'image", "st-ok"],
    unsupported: ["Import non vérifiable", "st-warn"]
  };

  function loadUsage(cve, box) {
    clearTimeout(usageTimer);
    api("GET", "/api/v1/cves/" + encodeURIComponent(cve) + "/usage")
      .then(function (u) {
        if (!box.isConnected) return;
        renderUsage(cve, box, u);
        if (u.analyses.some(function (a) { return a.status === "running"; })) {
          usageTimer = setTimeout(function () { loadUsage(cve, box); }, 2500);
        }
      })
      .catch(function (e) { box.replaceChildren(el("p", { class: "hint", text: e.message })); });
  }

  function hitList(title, hits, total, project) {
    if (!hits.length) return null;
    var more = total > hits.length ? " (" + hits.length + " sur " + total + ")" : "";
    return el("details", { class: "usage-hits" }, [
      el("summary", { text: title + more }),
      el("ul", {}, hits.map(function (h) {
        return el("li", {}, [
          el("a", { href: "/code/file?project=" + encodeURIComponent(project) + "&path=" + encodeURIComponent(h.path) + "#L" + h.line,
            class: "mono small", text: h.path + ":" + h.line }),
          " ",
          el("a", { href: h.url, target: "_blank", rel: "noopener noreferrer", class: "small hint", text: "source ↗" }),
          el("div", { class: "mono small hint", text: h.snippet })
        ]);
      }))
    ]);
  }

  // What the analysis looked for, so a verdict can be judged.
  function searchedText(p, symbols) {
    var parts = [];
    if (p.searched_imports && p.searched_imports.length) parts.push("imports de " + p.searched_imports.join(", "));
    else if (p.verdict !== "system") parts.push("imports non reconnaissables pour ce type de paquet");
    if (p.searched_manifests && p.searched_manifests.length) parts.push("manifestes citant " + p.searched_manifests.join(", "));
    if (symbols && symbols.length) parts.push("appels de " + symbols.join(", "));
    return parts.length ? el("div", { class: "hint usage-searched", text: "Cherché : " + parts.join(" · ") }) : null;
  }

  // ── SonarQube quality gate of the linked projects (spec 022) ────────
  var gateCache = {};
  var GATE_TTL = 5 * 60 * 1000;
  var GATE_LOOKS = {
    passed: ["✅ Quality gate passée", "st-ok"],
    failed: ["❌ Quality gate échouée", "st-danger"],
    none: ["⚠️ Quality gate non calculée", "st-warn"],
    not_found: ["⚠️ Absent de SonarQube", "st-warn"],
    error: ["⚠️ SonarQube indisponible", "st-warn"]
  };
  var GATE_METRICS = {
    new_coverage: "Couverture du nouveau code", coverage: "Couverture",
    new_duplicated_lines_density: "Duplication du nouveau code", duplicated_lines_density: "Duplication",
    new_reliability_rating: "Fiabilité du nouveau code", reliability_rating: "Fiabilité",
    new_security_rating: "Sécurité du nouveau code", security_rating: "Sécurité",
    new_maintainability_rating: "Maintenabilité du nouveau code", sqale_rating: "Maintenabilité",
    new_security_hotspots_reviewed: "Hotspots revus (nouveau code)", security_hotspots_reviewed: "Hotspots revus",
    new_violations: "Nouveaux problèmes"
  };
  var GATE_MATCHED = { direct: "projet SonarQube", manual: "correspondance choisie", auto: "correspondance automatique" };

  function projectSource(key) {
    return key.indexOf("gitlab:") === 0 ? "GitLab" : key.indexOf("gitea:") === 0 ? "Gitea" : "SonarQube";
  }

  // One request per project every few minutes: the usage box redraws while an analysis runs.
  function gateVerdict(key) {
    var hit = gateCache[key];
    if (hit && Date.now() - hit.at < GATE_TTL) return hit.promise;
    var promise = api("GET", "/api/v1/code/quality-gate?project=" + encodeURIComponent(key))
      .catch(function (e) { return { status: "error", message: e.message }; });
    gateCache[key] = { at: Date.now(), promise: promise };
    return promise;
  }

  function gateTitle(g) {
    if (g.status === "not_found") {
      return "Aucun projet SonarQube trouvé" + (g.tried && g.tried.length ? " (clés essayées : " + g.tried.join(", ") + ")" : "") +
        ". Choisissez-le sur la page Projets.";
    }
    if (g.status === "error") return g.message || "SonarQube n'a pas répondu.";
    var lines = ["Projet SonarQube " + g.sonar_key + " · " + (GATE_MATCHED[g.matched] || g.matched)];
    if (g.status === "none") lines.push("Pas de quality gate calculée : projet jamais analysé ?");
    (g.conditions || []).forEach(function (c) {
      var op = c.comparator === "GT" ? "> " : c.comparator === "LT" ? "< " : "";
      lines.push("✗ " + (GATE_METRICS[c.metricKey] || c.metricKey) + " : " + (c.actualValue || "—") +
        (c.errorThreshold ? " (seuil " + op + c.errorThreshold + ")" : ""));
    });
    return lines.join("\n");
  }

  function gateBadge(key) {
    var badge = el("span", { class: "pill muted gate", text: "🔄 SonarQube…", title: "Lecture de la quality gate SonarQube" });
    gateVerdict(key).then(function (g) {
      var look = GATE_LOOKS[g.status];
      if (!look) { badge.remove(); return; }
      var href = g.dashboard || (g.status === "not_found" ? "/projects#quality-gate" : null);
      var next = el(href ? "a" : "span", {
        class: "pill gate " + look[1], text: look[0], title: gateTitle(g), href: href,
        target: g.dashboard ? "_blank" : null, rel: g.dashboard ? "noopener noreferrer" : null
      });
      badge.replaceWith(next);
    });
    return badge;
  }

  function renderUsage(cve, box, u) {
    var nodes = [];
    if (!u.configured) {
      box.replaceChildren(el("p", { class: "hint", text: "Ni SonarQube ni GitLab n'est configuré (Administration)." }));
      return;
    }
    if (!u.projects.length) {
      box.replaceChildren(el("p", { class: "hint" }, [
        "Aucun projet SonarQube ou GitLab n'est lié aux images touchées. ",
        el("a", { href: "/projects", text: "Lier un projet" })
      ]));
      return;
    }
    if (occurrences) occurrences.usage(u);
    var running = u.analyses.some(function (a) { return a.status === "running"; });
    var last = u.analyses[0];
    var symbols = el("input", {
      type: "text", maxlength: "1000", spellcheck: "false", class: "mono",
      placeholder: "Facultatif : fonctions vulnérables, ex. yaml.load, ObjectMapper.readValue",
      "aria-label": "Fonctions vulnérables"
    });
    symbols.value = last ? last.symbols.join(", ") : "";
    var sug = u.suggestion && u.suggestion.symbols.length ? u.suggestion : null;
    if (!symbols.value && sug) symbols.value = sug.symbols.join(", ");
    var run = el("button", { type: "button", class: "primary", text: running ? "Analyse en cours…" : (u.analyses.length ? "Relancer l'analyse" : "Analyser le code") });
    run.disabled = running;
    run.addEventListener("click", function () {
      run.disabled = true;
      api("POST", "/api/v1/cves/" + encodeURIComponent(cve) + "/usage", { symbols: symbols.value, refresh: refresh.checked })
        .then(function () { loadUsage(cve, box); })
        .catch(function (e) { toast(e.message, "danger"); run.disabled = false; });
    });
    nodes.push(el("ul", { class: "gate-projects", "aria-label": u.projects.length + " projet(s) lié(s)" }, u.projects.map(function (p) {
      return el("li", {}, [
        el("span", { class: "strong", text: p.name }), " ",
        el("span", { class: "tag", text: projectSource(p.key) }),
        u.quality_gate ? " " : null, u.quality_gate ? gateBadge(p.key) : null
      ]);
    })));
    nodes.push(el("p", { class: "hint", text:
      "Pathos lit le code via SonarQube, GitLab ou Gitea et cherche la déclaration, les imports et, si vous les nommez, les appels des fonctions vulnérables (par le nom, sans résolution des types)." }));
    var refresh = el("input", { type: "checkbox" });
    nodes.push(el("div", { class: "usage-form" }, [symbols, run]));
    if (sug) {
      var use = el("button", { type: "button", class: "small", text: "Utiliser" });
      use.addEventListener("click", function () { symbols.value = sug.symbols.join(", "); });
      nodes.push(el("div", { class: "hint" }, [
        "Fonctions vulnérables publiées (" + sug.sources.join(", ") + ") : ",
        el("span", { class: "mono", text: sug.symbols.join(", ") }), " ", use
      ]));
    } else if (u.suggestion) {
      nodes.push(el("div", { class: "hint", text: "OSV et GitHub ne publient pas de fonctions vulnérables pour cette CVE : nommez-les d'après l'avis, si vous les connaissez." }));
    }
    nodes.push(el("label", { class: "hint usage-refresh", title: "Par défaut, seul le code modifié depuis la dernière lecture est relu (nouvelle analyse SonarQube, nouveau commit GitLab)." },
      [refresh, " Relire tout le code (ignorer l'index)"]));

    u.analyses.forEach(function (a) {
      var browse = "/code/tree?project=" + encodeURIComponent(a.project_key) + "&path=";
      var linked = u.projects.filter(function (p) { return p.key === a.project_key; })[0];
      var pick = null;
      if (occurrences && linked && a.result) {
        pick = el("button", { type: "button", class: "small", text: "Sélectionner ses images",
          title: "Coche, dans « Statut par occurrence », les dépôts liés à ce projet : " + linked.repositories.join(", ") });
        pick.addEventListener("click", function () {
          occurrences.show();
          occurrences.select(linked.repositories);
          occurrences.node.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      }
      var head = el("div", { class: "usage-head" }, [
        el("span", {}, [el("strong", { text: a.project_name }), " ", el("a", { href: browse, class: "small", text: "Parcourir le code" }), " ", pick]),
        el("span", { class: "hint", text:
          a.status === "running" ? "analyse en cours…" :
          (a.finished_at ? "analysé le " + a.finished_at.replace("T", " ").slice(0, 16) + " UTC par " + a.started_by : "") })
      ]);
      var children = [head];
      if (a.status === "failed") children.push(el("div", { class: "alert danger", text: a.error || "échec" }));
      var r = a.result;
      if (r) {
        children.push(el("div", { class: "hint", text:
          (r.files_cached ? r.files_cached + " fichier(s) depuis l'index, " : "") +
          r.files_read + " lu(s) maintenant, " + r.files_listed + " dans le projet" +
          (r.files_skipped ? ", " + r.files_skipped + " ignoré(s) (taille ou limite)" : "") +
          (r.list_truncated ? ", liste tronquée" : "") }));
        r.packages.forEach(function (p) {
          var v = VERDICTS[p.verdict] || [p.verdict, ""];
          children.push(el("div", { class: "usage-pkg" }, [
            el("div", {}, [
              el("span", { class: "pill " + v[1], text: v[0] }), " ",
              el("span", { class: "mono strong", text: p.name + " " + (p.version || "") }),
              p.manager ? el("span", { class: "tag", text: p.manager }) : null
            ]),
            searchedText(p, a.symbols),
            hitList("Appels", p.calls, p.calls_total, a.project_key),
            hitList("Appels du même nom dans des fichiers qui n'importent pas le paquet (sans doute une autre librairie)", p.calls_elsewhere || [], p.calls_elsewhere_total || 0, a.project_key),
            a.symbols.length && !p.calls_total && !p.calls_elsewhere_total && p.verdict !== "system"
              ? el("div", { class: "hint", text: "Aucun appel de " + a.symbols.join(", ") + " trouvé. Seuls les appels de fonction sont reconnus, pas les simples mentions dans le texte." })
              : null,
            hitList("Imports", p.imports, p.imports_total, a.project_key),
            hitList("Déclarations", p.declared, p.declared.length, a.project_key)
          ]));
        });
      }
      nodes.push(el("div", { class: "usage-project" }, children));
    });
    box.replaceChildren.apply(box, nodes);
  }

  var LAYER_LABELS = { os: "OS", container: "Conteneur", application: "Application", unknown: "Indéterminé" };

  // ── binary analysis (.jar / .war / .ear from ECR layers) ─────────────
  var binaryTimer = null;
  var BIN_VERDICTS = {
    called: ["Fonction appelée par l'application", "st-danger"],
    called_by_dependency: ["Fonction appelée par une autre librairie", "st-danger"],
    referenced: ["Utilisée par l'application", "st-danger"],
    referenced_by_dependency: ["Utilisée seulement par d'autres librairies", "st-warn"],
    not_found: ["Embarquée, utilisée par rien", "st-ok"],
    unsupported: ["Paquets Java inconnus", "st-warn"]
  };

  // ── every fixed version (one per branch) ───────────────────────────
  function loadFixes(cve, box) {
    api("GET", "/api/v1/cves/" + encodeURIComponent(cve) + "/fixes")
      .then(function (f) { if (box.isConnected) renderFixes(box, f); })
      .catch(function (e) { box.replaceChildren(el("p", { class: "hint", text: e.message })); });
  }

  function renderFixes(box, f) {
    var out = [];
    var rows = f.packages.map(function (p) {
      var versions = p.fixed.slice();
      if (p.inspector && versions.indexOf(p.inspector) < 0) versions.push(p.inspector);
      return el("tr", {}, [
        el("td", { class: "mono", text: (p.name || "—") + " " + (p.version || "") }),
        el("td", { class: "mono" }, versions.length ? versions.map(function (v, i) {
          var cls = "pill " + (v === p.recommended ? "st-ok" : "muted");
          var title = v === p.recommended ? "Correctif de la branche installée" : (v === p.inspector && p.fixed.indexOf(v) < 0 ? "Indiqué par AWS Inspector" : "");
          return el("span", { class: cls, title: title, text: v + (v === p.inspector ? " (AWS)" : "") });
        }).concat(p.note ? [el("div", { class: "hint", text: p.note })] : [])
          : [el("span", { class: "hint", text: p.note || "aucune version publiée trouvée" })]),
        el("td", { class: "mono strong", text: p.installed_fixed ? "déjà corrigée selon OSV" : p.recommended || "—" })
      ]);
    });
    out.push(el("div", { class: "table-wrap" }, [el("table", { class: "data fixes" }, [
      el("thead", {}, [el("tr", {}, [el("th", { text: "Paquet installé" }), el("th", { text: "Versions corrigées" }), el("th", { text: "Pour cette version" })])]),
      el("tbody", {}, rows)
    ])]));
    if (f.description.length) {
      out.push(el("p", { class: "hint", text: "Versions nommées dans la description : " + f.description.join(", ") + "." }));
    }
    if (f.published.length) {
      var lines = f.published.map(function (x) {
        return el("li", { class: "mono small", text: x.ecosystem + " · " + x.package + " : " +
          (x.introduced === "0" ? "" : "de " + x.introduced + " ") + "corrigé en " + x.fixed + " (" + x.source + ")" });
      });
      out.push(el("details", {}, [el("summary", { text: "Toutes les branches publiées par OSV (" + f.published.length + ")" }), el("ul", { class: "d-list" }, lines)]));
    }
    out.push(el("p", { class: "hint", text: f.looked_up
      ? "« Pour cette version » : le correctif de la branche installée, sinon la plus proche au-dessus. Sources : OSV.dev (avis GitHub, Debian, Ubuntu, Alpine…), AWS Inspector, description."
      : "OSV.dev n'a pas répondu ou les recherches externes sont désactivées : seules les versions d'AWS Inspector et de la description sont affichées." }));
    box.replaceChildren.apply(box, out);
  }

  function loadBinary(cve, box) {
    clearTimeout(binaryTimer);
    api("GET", "/api/v1/cves/" + encodeURIComponent(cve) + "/binary")
      .then(function (b) {
        if (!box.isConnected) return;
        renderBinary(cve, box, b);
        if (b.analyses.some(function (a) { return a.status === "running"; })) {
          binaryTimer = setTimeout(function () { loadBinary(cve, box); }, 3000);
        }
      })
      .catch(function (e) { box.replaceChildren(el("p", { class: "hint", text: e.message })); });
  }

  function binHits(title, hits, total) {
    if (!hits.length) return null;
    var more = total > hits.length ? " (" + hits.length + " sur " + total + ")" : "";
    return el("details", { class: "usage-hits" }, [
      el("summary", { text: title + more }),
      el("ul", {}, hits.map(function (h) {
        var where = h.class + (h.method ? "." + h.method : "") + (h.line ? " : ligne " + h.line : "");
        return el("li", {}, [
          el("span", { class: "mono small", text: where }), " → ",
          el("span", { class: "mono small strong", text: h.member }),
          h.source ? el("span", {}, [" ", el("a", { href: "/code/search?path=" + encodeURIComponent(h.source), class: "small hint", text: "chercher " + h.source })]) : null
        ]);
      }))
    ]);
  }

  function renderBinary(cve, box, b) {
    var usable = b.targets.filter(function (t) { return !t.reason; });
    if (!b.targets.length) {
      box.replaceChildren(el("p", { class: "hint", text: "Inspector ne situe pas cette vulnérabilité dans une archive Java (.jar, .war, .ear)." }));
      return;
    }
    var nodes = [];
    b.targets.forEach(function (t) {
      nodes.push(el("div", { class: "hint" }, [
        el("span", { class: "mono", text: t.repository + " · /" + t.archive }),
        t.packages.some(function (p) { return p.inner; }) ? " ⊃ " + t.packages.map(function (p) { return p.inner || p.name; }).join(", ") : null,
        t.reason ? el("div", { class: "small", text: "Non analysable : " + t.reason }) : null
      ]));
    });
    if (usable.length) {
      var running = b.analyses.some(function (a) { return a.status === "running"; });
      var last = b.analyses[0];
      var symbols = el("input", {
        type: "text", maxlength: "1000", spellcheck: "false", class: "mono",
        placeholder: "Facultatif : fonctions vulnérables, ex. HttpClients.createDefault",
        "aria-label": "Fonctions vulnérables (binaires)"
      });
      symbols.value = last ? last.symbols.join(", ") : "";
      if (!symbols.value && b.suggestion && b.suggestion.symbols.length) symbols.value = b.suggestion.symbols.join(", ");
      var refresh = el("input", { type: "checkbox" });
      var run = el("button", { type: "button", class: "primary", text: running ? "Analyse en cours…" : (b.analyses.length ? "Relancer" : "Analyser les binaires") });
      run.disabled = running;
      run.addEventListener("click", function () {
        run.disabled = true;
        api("POST", "/api/v1/cves/" + encodeURIComponent(cve) + "/binary", { symbols: symbols.value, refresh: refresh.checked })
          .then(function () { loadBinary(cve, box); })
          .catch(function (e) { toast(e.message, "danger"); run.disabled = false; });
      });
      nodes.push(el("p", { class: "hint", text: "Pathos télécharge la couche de l'image depuis ECR, extrait l'archive et lit le bytecode : classes utilisées et méthodes appelées, attribuées exactement à la librairie." }));
      nodes.push(el("div", { class: "usage-form" }, [symbols, run]));
      nodes.push(el("label", { class: "hint usage-refresh", title: "Par défaut, une couche déjà lue n'est pas téléchargée à nouveau." },
        [refresh, " Télécharger à nouveau (ignorer le cache)"]));
    }
    b.analyses.forEach(function (a) {
      var children = [el("div", { class: "usage-head" }, [
        el("strong", { class: "mono", text: a.label }),
        el("span", { class: "hint", text: a.status === "running" ? (a.progress || "analyse en cours…") :
          (a.finished_at ? "analysé le " + a.finished_at.replace("T", " ").slice(0, 16) + " UTC par " + a.started_by : "") })
      ])];
      if (a.status === "failed") children.push(el("div", { class: "alert danger", text: a.error || "échec" }));
      var r = a.result;
      if (r) {
        children.push(el("div", { class: "hint", text:
          r.app_classes + " classe(s) de l'application, " + r.classes + " au total, " + r.jars + " librairie(s) embarquée(s) · " +
          (r.cached ? "depuis le cache" : Math.round(r.downloaded_bytes / 1048576) + " Mo téléchargés") }));
        if (r.problems.length) children.push(el("details", { class: "usage-hits" }, [
          el("summary", { text: r.problems.length + " entrée(s) illisible(s)" }),
          el("ul", {}, r.problems.map(function (p) { return el("li", { class: "mono small", text: p }); }))
        ]));
        r.packages.forEach(function (p) {
          var v = BIN_VERDICTS[p.verdict] || [p.verdict, ""];
          var deps = p.dependents.length ? el("details", { class: "usage-hits" }, [
            el("summary", { text: "Librairies qui l'utilisent (" + p.dependents_total + ")" }),
            el("ul", {}, p.dependents.map(function (d) {
              return el("li", { class: "mono small", text: d.jar + " : " + d.classes + " classe(s)" + (d.calls ? ", " + d.calls + " appel(s) des fonctions nommées" : "") });
            }))
          ]) : null;
          children.push(el("div", { class: "usage-pkg" }, [
            el("div", {}, [
              el("span", { class: "pill " + v[1], text: v[0] }), " ",
              el("span", { class: "mono strong", text: p.name + " " + (p.version || "") })
            ]),
            p.searched.length ? el("div", { class: "hint usage-searched", text: "Cherché : " +
              (p.searched_exact ? "classes de " + (p.inner || p.name) + " (" + p.searched.length + " paquet(s) Java)" : "paquets " + p.searched.join(", ")) +
              (a.symbols.length ? " · appels de " + a.symbols.join(", ") : "") }) : null,
            binHits("Appels des fonctions nommées", p.calls, p.calls_total),
            p.members.length ? el("details", { class: "usage-hits" }, [
              el("summary", { text: "Ce que l'application en utilise (" + p.members.length + ")" }),
              el("ul", {}, p.members.map(function (m) { return el("li", { class: "mono small", text: m[0] + " ×" + m[1] }); }))
            ]) : null,
            binHits("Classes de l'application qui l'utilisent", p.refs, p.refs_total),
            deps
          ]));
        });
      }
      nodes.push(el("div", { class: "usage-project" }, children));
    });
    box.replaceChildren.apply(box, nodes);
  }

  // ── automatic pre-treatment: proposal, confidence, evidence ─────────
  var PLACE_KINDS = { ecs: "ECS", lambda: "Lambda", image: "image", machine: "machine" };
  var ASSESS_MAX_LINES = 6;

  function confidenceLevel(c) {
    return c >= 80 ? "high" : c >= 50 ? "mid" : "low";
  }

  function assessmentCard(d) {
    var a = d.assessment;
    var proposal = a.proposal || "none";
    var level = a.proposal ? confidenceLevel(a.confidence) : "none";
    var meter = el("div", { class: "assess-meter", role: "meter", "aria-valuemin": "0", "aria-valuemax": "100",
      "aria-valuenow": String(a.confidence), "aria-label": "Confiance" }, [el("span", { style: "width:" + a.confidence + "%" })]);
    if (a.threshold) meter.appendChild(el("i", { class: "assess-threshold", style: "left:" + a.threshold + "%", title: "Seuil de validation automatique : " + a.threshold + " %" }));
    var status = a.applied
      ? el("span", { class: "pill st-ok", text: "Validée automatiquement" })
      : a.proposal && a.threshold && a.confidence >= a.threshold
        ? el("span", { class: "pill muted", text: "Au-dessus du seuil" + (d.triage_status ? " · décision humaine conservée" : "") })
        : a.proposal && d.triage_status === a.proposal
          ? el("span", { class: "pill muted", text: "Conforme à la décision" })
          : null;
    var apply = null;
    if (a.proposal && d.triage_status !== a.proposal) {
      apply = el("button", { type: "button", class: "small", text: "Appliquer la proposition",
        title: "Enregistre « " + TRIAGE[a.proposal] + " » comme décision de la CVE, en votre nom, avec cette justification" });
      apply.addEventListener("click", function () {
        apply.disabled = true;
        saveTriage(d.cve, a.proposal, "Proposition du pré-traitement (" + a.confidence + " %) : " + a.summary, null)
          .then(function () { tableStale = true; syncRow(d.cve, a.proposal, a.summary); openDrawer(d.cve); })
          .catch(function () { apply.disabled = false; });
      });
    }

    var head = el("div", { class: "assess-head" }, [
      el("div", { class: "assess-verdict" }, [
        el("div", { class: "assess-kicker", text: "Pré-traitement automatique" }),
        el("span", { class: "pill big tri-" + proposal, text: a.proposal ? TRIAGE[a.proposal] : "À examiner" }),
        status
      ]),
      el("div", { class: "assess-score" }, [
        el("div", { class: "assess-pct", text: a.proposal ? a.confidence + " %" : "—" }),
        el("div", { class: "assess-kicker", text: "confiance" + (a.threshold ? " · seuil " + a.threshold + " %" : "") })
      ])
    ]);

    // Lines that differ only by their image or machine are shown once.
    var groups = [];
    var byKey = {};
    a.lines.forEach(function (l) {
      var key = [l.proposal, l.confidence, l.reason, l.package, l.layer, l.searched, l.found].join("|");
      if (!byKey[key]) { byKey[key] = { line: l, places: [] }; groups.push(byKey[key]); }
      byKey[key].places.push(l);
    });
    var rows = groups.map(function (g) {
      var l = g.line;
      var places = [];
      g.places.forEach(function (p, i) {
        if (i) places.push(" ");
        places.push(el("span", { class: "tag", text: PLACE_KINDS[p.kind] || p.kind }), " ", el("span", { class: "mono strong", text: p.place }));
      });
      var found = l.found === null
        ? el("span", { class: "found found-none", text: "pas cherché" })
        : l.found
          ? el("span", { class: "found found-yes", text: "✓ trouvé" })
          : el("span", { class: "found found-no", text: "✗ absent" });
      return el("li", { class: "assess-line prop-" + (l.proposal || "none") + " lvl-" + (l.proposal ? confidenceLevel(l.confidence) : "none") }, [
        el("div", { class: "assess-where" }, places.concat([" ",
          el("span", { class: "layer layer-" + l.layer, text: LAYER_LABELS[l.layer] || l.layer }), " ",
          el("span", { class: "mono small", text: l.package })
        ])),
        el("div", { class: "assess-what" }, [
          found, " ",
          el("span", { class: "small", text: l.searched })
        ]),
        el("div", { class: "assess-why" }, [
          el("span", { class: "pill tri-" + (l.proposal || "none"), text: l.proposal ? TRIAGE[l.proposal] + " · " + l.confidence + " %" : "à juger" }), " ",
          el("span", { class: "hint", text: l.reason })
        ])
      ]);
    });
    var list = el("ul", { class: "assess-lines" }, rows.slice(0, ASSESS_MAX_LINES));
    var more = rows.length > ASSESS_MAX_LINES
      ? el("details", { class: "assess-more" }, [
          el("summary", { text: (rows.length - ASSESS_MAX_LINES) + " autre(s) ligne(s)" }),
          el("ul", { class: "assess-lines" }, rows.slice(ASSESS_MAX_LINES))
        ])
      : null;

    return el("section", { class: "assess assess-" + level + " assess-" + proposal, "aria-label": "Pré-traitement automatique" }, [
      head,
      meter,
      el("p", { class: "assess-summary", text: a.summary }),
      list,
      more,
      apply ? el("div", { class: "actions" }, [apply]) : null
    ]);
  }

  // Context and risk of each occurrence (spec 023 FR-017): read only, links to the
  // application of origin (« Classer ») or to the applications (« Rattacher »), only with
  // the read right on Applications (027 FR-025).
  // The band follows the displayed (rounded) score, as on the server (risk::band).
  function riskBand(score) {
    var s = Math.round(score);
    return s >= 75 ? 4 : s >= 50 ? 3 : s >= 25 ? 2 : 1;
  }

  function frNumber(n) {
    return String(Math.round(n * 100) / 100).replace(".", ",");
  }

  function riskSection(d) {
    var occ = (d.occurrences || []).filter(function (o) { return o.risk; });
    if (!occ.length) return null;
    var canLink = document.body.hasAttribute("data-applications");
    var items = occ.map(function (o) {
      var r = o.risk;
      var defaulted = r.importance_defaulted || r.exposure_defaulted;
      return el("li", { class: r.open ? "" : "closed" }, [
        el("div", {}, [
          el("span", { class: "risk risk-" + riskBand(r.score) + (r.open ? "" : " risk-closed"), text: String(Math.round(r.score)),
            title: "Score de l'occurrence" + (r.open ? "" : " (traitée)") }),
          el("strong", { text: o.label }),
          el("span", { class: "sub", text: " · évaluée sur " + r.level_label.toLowerCase() + " " + r.label })
        ]),
        el("div", { class: "hint small", text: "Importance " + r.importance + " (" + r.importance_origin + ") · exposition " +
          r.exposure_label + " (" + r.exposure_origin + "), coefficient " + frNumber(r.coefficient) + " · I × C = " + frNumber(r.raw) }),
        el("div", { class: "small" }, [
          defaulted ? el("span", { class: "pill st-warn", text: "contexte par défaut", title: "Importance ou exposition à la classification par défaut de l'organisation" }) : null,
          defaulted && canLink ? document.createTextNode(" ") : null,
          canLink ? el("a", { href: r.href, text: r.action === "Classer" ? "Classer (" + (r.application_name || "application") + ")" : "Rattacher à une application" }) : null
        ])
      ]);
    });
    return section("Contexte et risque", [
      el("p", { class: "hint", text: "Score de chaque occurrence : importance et exposition effectives de l'élément où la vulnérabilité est évaluée (conteneur, image ou machine). Le risque de la CVE est le maximum des occurrences ouvertes." }),
      el("ul", { class: "d-list risk-list" }, items)
    ]);
  }

  function section(title, children) {
    return el("section", { class: "d-section" }, [el("h3", { text: title })].concat(children));
  }

  function renderDetail(d) {
    var body = drawer.querySelector('[data-d="body"]');
    drawer.querySelector('[data-d="cve"]').textContent = d.cve;
    body.textContent = "";

    var head = el("div", { class: "d-head" }, [
      el("span", { class: "sev sev-" + sevClass(d.severity), text: d.severity }),
      d.exploit ? el("span", { class: "pill st-danger", text: "Exploit public" }) : null,
      d.fix ? el("span", { class: "pill st-ok", text: "Correctif disponible" }) : null,
      d.sources && d.sources.length ? el("span", { class: "pill muted", title: "Sources qui ont vu cette vulnérabilité", text: "Vu par " + sourcesText(d.sources) }) : null
    ]);
    body.appendChild(head);
    if (d.title) body.appendChild(el("p", { class: "d-title", text: d.title }));
    if (d.assessment) body.appendChild(assessmentCard(d));

    body.appendChild(
      el("div", { class: "d-tiles" }, [
        tile("CVSS" + (d.cvss_source ? " · " + SCORE_SOURCES[d.cvss_source] : ""), d.cvss !== null ? d.cvss.toFixed(1) : "—"),
        tile("EPSS" + (d.epss_source ? " · " + SCORE_SOURCES[d.epss_source] : ""), d.epss !== null ? (d.epss * 100).toFixed(1) + " %" : "—"),
        tile("Images", String(d.images.length)),
        tile("Conteneurs", String(d.containers)),
        d.machines && d.machines.length ? tile("Machines", String(d.machines.length)) : null,
        d.risk !== null && d.risk !== undefined ? tile("Risque" + (d.risk_closed ? " · traitée" : ""), String(Math.round(d.risk))) : null
      ])
    );
    var risks = riskSection(d);
    if (risks) body.appendChild(risks);

    if (d.description) {
      var desc = section("Description", [el("p", { class: "d-desc", text: d.description })]);
      var copy = el("button", { type: "button", class: "small", text: "Copier", title: "Copier la description dans le presse-papiers" });
      copy.addEventListener("click", function () { copyText(d.description, "Description copiée."); });
      var h = desc.querySelector("h3");
      desc.replaceChild(
        el("div", { class: "d-section-head" }, [h.cloneNode(true), el("div", { class: "d-section-actions" }, [copy, copilotLink(d)])]),
        h
      );
      body.appendChild(desc);
    }

    // Triage form
    var select = el("select", { "aria-label": "Décision" }, [el("option", { value: "", text: "À trier (dette)" })]);
    Object.keys(TRIAGE).forEach(function (k) {
      select.appendChild(el("option", { value: k, text: TRIAGE[k], selected: d.triage_status === k }));
    });
    var note = el("textarea", { rows: "3", maxlength: "2000", placeholder: "Justification : mitigation, contexte, ticket…" });
    note.value = d.note || "";
    var save = el("button", { type: "button", class: "primary", text: "Enregistrer la décision" });
    save.addEventListener("click", function () {
      save.disabled = true;
      saveTriage(d.cve, select.value, note.value, null)
        .then(function () { tableStale = true; syncRow(d.cve, select.value, note.value); openDrawer(d.cve); })
        .catch(function () {})
        .finally(function () { save.disabled = false; });
    });
    var cveForm = el("div", { class: "stack" }, [select, note, el("div", { class: "actions" }, [save])]);
    var decision = section("Décision de triage", [cveForm]);
    body.appendChild(decision);

    // Per-occurrence statuses, shown on request only.
    occurrences = d.occurrences.length > 1 || (d.occurrences.length && d.occurrences[0].status) ? occurrenceSection(d) : null;
    if (occurrences) {
      var own = d.occurrences.filter(function (o) { return o.status; }).length;
      var byCve = el("button", { type: "button", class: "small", text: "Pour toute la CVE" });
      var byOcc = el("button", { type: "button", class: "small", text: "Par occurrence (" + d.occurrences.length + ")",
        title: "Un statut par dépôt d'image ou par machine" + (own ? " ; " + own + " occurrence(s) en ont déjà un" : "") });
      var ownHint = el("p", { class: "hint", text: own
        ? own + " occurrence(s) (dépôts, machines) ont un statut propre, qui prime sur cette décision."
        : "" });
      if (own) cveForm.insertBefore(ownHint, cveForm.firstChild);
      var setMode = function (perOccurrence) {
        occurrenceMode[d.cve] = perOccurrence;
        byCve.setAttribute("aria-pressed", String(!perOccurrence));
        byOcc.setAttribute("aria-pressed", String(perOccurrence));
        cveForm.hidden = perOccurrence;
        occurrences.node.hidden = !perOccurrence;
      };
      byCve.addEventListener("click", function () { setMode(false); });
      byOcc.addEventListener("click", function () { setMode(true); });
      occurrences.show = function () { setMode(true); };
      var h = decision.querySelector("h3");
      decision.insertBefore(el("div", { class: "mode-switch", role: "group", "aria-label": "Portée de la décision" }, [byCve, byOcc]), h.nextSibling);
      decision.parentNode.insertBefore(occurrences.node, decision.nextSibling);
      setMode(!!occurrenceMode[d.cve]);
    }

    body.appendChild(scoreSection(d));

    var links = [];
    if (d.is_cve) {
      links.push(el("a", { href: d.euvd_url, target: "_blank", rel: "noopener noreferrer", class: "button", text: "Fiche EUVD (ENISA)" }));
      links.push(el("a", { href: d.nvd_url, target: "_blank", rel: "noopener noreferrer", class: "button", text: "Fiche NVD" }));
    }
    if (links.length) body.appendChild(el("div", { class: "actions" }, links));

    if (d.packages.length) {
      var fixesBox = el("div", { class: "fixes" }, [el("p", { class: "hint", text: "Recherche des versions corrigées…" })]);
      body.appendChild(section("Versions corrigées", [fixesBox]));
      loadFixes(d.cve, fixesBox);
      body.appendChild(
        section("Paquets et chemins (" + d.packages.length + ")", [
          el("ul", { class: "d-list" }, d.packages.map(function (p) {
            return el("li", {}, [
              el("div", {}, [
                el("span", { class: "mono strong", text: (p.name || "—") + " " + (p.version || "") }),
                p.package_manager ? el("span", { class: "tag", text: p.package_manager }) : null,
                p.fixed_in_version && p.fixed_in_version !== "NotAvailable"
                  ? el("span", { class: "pill st-ok", text: "corrigé en " + p.fixed_in_version })
                  : null
              ]),
              el("div", { class: "mono small path", text: p.file_path || "chemin non fourni par Inspector" }),
              foundOn(p, d),
              p.layer ? el("div", { class: "layer-reason" }, [
                el("span", { class: "layer layer-" + p.layer.value, text: LAYER_LABELS[p.layer.value] || p.layer.value }), " ",
                p.layer.reason
              ]) : null,
              p.remediation ? el("div", { class: "hint", text: p.remediation }) : null
            ]);
          }))
        ])
      );
    }

    var usageBox = el("div", { class: "usage" }, [el("p", { class: "hint", text: "Chargement…" })]);
    body.appendChild(section("Usage dans le code", [usageBox]));
    loadUsage(d.cve, usageBox);

    var binaryBox = el("div", { class: "usage" }, [el("p", { class: "hint", text: "Chargement…" })]);
    body.appendChild(section("Usage dans les binaires (.jar, .war)", [binaryBox]));
    loadBinary(d.cve, binaryBox);


    if (d.images.length) {
      body.appendChild(
        section("Images concernées", [
          el("ul", { class: "d-list" }, d.images.map(function (i) {
            return el("li", {}, [
              el("div", {}, [
                el("span", { class: "mono strong", text: i.repo }),
                " ",
                el("span", { class: "hint", text: usageText(i) }),
                i.sources && (i.sources.length > 1 || i.sources[0] !== "inspector")
                  ? el("span", { class: "pill muted", text: sourcesText(i.sources) }) : null
              ]),
              i.read_at ? el("div", { class: "hint", text: "Lu chez Microsoft le " + fmtDate(i.read_at) }) : null,
              el("div", { class: "chip-list" }, i.tags.map(function (t) { return el("span", { class: "chip", text: t }); })),
              el("div", { class: "mono small", text: i.hash }),
              i.containers && i.containers.length
                ? el("details", { class: "containers" }, [
                    el("summary", { text: i.containers.length + " conteneur(s) ECS" }),
                    el("ul", {}, i.containers.map(function (c) {
                      return el("li", { class: "mono small", text: [c.cluster, c.group, c.container].filter(Boolean).join(" › ") +
                        " · tâche " + c.task + (c.launch_type ? " · " + c.launch_type : "") });
                    }))
                  ])
                : null
            ]);
          }))
        ])
      );
    }

    if (d.machines && d.machines.length) {
      body.appendChild(
        section("Machines (" + d.machines.length + ")", [
          el("ul", { class: "d-list" }, d.machines.map(function (m) {
            var system = [m.os_platform, m.os_version].filter(Boolean).join(" ");
            return el("li", {}, [
              el("div", {}, [
                el("span", { class: "mono strong", text: m.name }), " ",
                el("span", { class: "hint", text: [m.kind === "workstation" ? "poste" : m.kind === "server" ? "serveur" : "", system,
                  m.group ? "groupe " + m.group : ""].filter(Boolean).join(" · ") })
              ]),
              el("ul", { class: "machine-software" }, m.software.map(function (sw) {
                return el("li", { class: "small" }, [
                  el("span", { class: "mono", text: (sw.name || "?") + " " + (sw.version || "") }),
                  sw.fixed ? el("span", { class: "hint", text: " → corrigé par " + sw.fixed }) : el("span", { class: "hint", text: " · pas de correctif indiqué" }),
                  sw.path ? el("div", { class: "mono small hint", text: sw.path }) : null
                ]);
              })),
              el("div", { class: "hint", text: "Dernière vue par Defender : " + fmtDate(m.last_seen) +
                (m.read_at ? " · lu le " + fmtDate(m.read_at) : "") })
            ]);
          }))
        ])
      );
    }

    if (d.history.length) {
      var occLabels = {};
      d.occurrences.forEach(function (o) { occLabels[o.repository] = o.label; });
      body.appendChild(
        section("Historique des décisions", [
          el("ol", { class: "d-history" }, d.history.map(function (h) {
            var none = h.repository ? "décision de la CVE" : "dette";
            var label = (h.repository ? (occLabels[h.repository] || h.repository) + " : " : "") +
              (h.old_status ? TRIAGE[h.old_status] || h.old_status : none) + " → " +
              (h.new_status ? TRIAGE[h.new_status] || h.new_status : none);
            return el("li", {}, [
              el("div", {}, [el("strong", { text: label }), " ", el("span", { class: "hint", text: fmtDate(h.changed_at) + (h.changed_by ? " · " + h.changed_by : "") })]),
              h.note ? el("div", { class: "hint", text: h.note }) : null
            ]);
          }))
        ])
      );
    }
  }

  // ── per-repository decisions (each occurrence of the CVE) ────────────
  var occurrences = null;
  // CVEs whose card shows the per-occurrence decision (kept across reloads of the card).
  var occurrenceMode = {};
  var USED_VERDICTS = ["called", "called_unverified", "imported"];
  var UNUSED_VERDICTS = ["not_found", "system"];

  // Repositories whose code uses the package (one linked project says so), and
  // those whose code does not (every linked project analysed, none uses it).
  function codeVerdicts(u) {
    var byProject = {};
    u.analyses.forEach(function (a) {
      if (a.status === "running" || !a.result) return;
      var verdicts = a.result.packages.map(function (p) { return p.verdict; });
      byProject[a.project_key] = verdicts.some(function (v) { return USED_VERDICTS.indexOf(v) >= 0; }) ? "used"
        : verdicts.length && verdicts.every(function (v) { return UNUSED_VERDICTS.indexOf(v) >= 0; }) ? "unused" : "unclear";
    });
    var byRepo = {};
    u.projects.forEach(function (p) {
      p.repositories.forEach(function (r) { (byRepo[r] = byRepo[r] || []).push(byProject[p.key] || "unknown"); });
    });
    var out = { used: [], unused: [] };
    Object.keys(byRepo).forEach(function (r) {
      if (byRepo[r].indexOf("used") >= 0) out.used.push(r);
      else if (byRepo[r].every(function (v) { return v === "unused"; })) out.unused.push(r);
    });
    return out;
  }

  function occurrenceSection(d) {
    var boxes = {};
    var count = el("span", { class: "hint" });
    var applyBtn = el("button", { type: "button", class: "primary", text: "Appliquer" });

    function checked() {
      return Object.keys(boxes).filter(function (r) { return boxes[r].checked; });
    }
    function refresh() {
      var n = checked().length;
      count.textContent = n + " occurrence(s) sélectionnée(s)";
      applyBtn.disabled = n === 0;
    }
    function select(repos) {
      Object.keys(boxes).forEach(function (r) { boxes[r].checked = repos.indexOf(r) >= 0; });
      refresh();
    }

    var list = el("ul", { class: "d-list occ-list" }, d.occurrences.map(function (o) {
      var box = el("input", { type: "checkbox", "aria-label": "Sélectionner " + o.label });
      box.addEventListener("change", refresh);
      boxes[o.repository] = box;
      var status = o.status || d.triage_status || "none";
      return el("li", {}, [box, el("div", {}, [
        el("div", {}, [
          el("span", { class: "mono strong", text: o.label }), " ",
          o.kind === "machine" ? el("span", { class: "pill muted", text: "machine" }) : null, " ",
          el("span", { class: "pill tri-" + status, text: status === "none" ? "À trier" : TRIAGE[status] || status }),
          o.status ? null : el("span", { class: "hint", text: d.triage_status ? " (décision de la CVE)" : "" })
        ]),
        el("div", { class: "hint", text: (o.kind === "machine" ? "machine Defender" : o.images + " image(s) · " + o.containers + " conteneur(s)") +
          (o.status ? " · " + fmtDate(o.changed_at) + (o.changed_by ? " · " + o.changed_by : "") : "") }),
        o.note ? el("div", { class: "hint", text: o.note }) : null
      ])]);
    }));

    var all = el("button", { type: "button", class: "small", text: "Tout" });
    all.addEventListener("click", function () { select(Object.keys(boxes)); });
    var none = el("button", { type: "button", class: "small", text: "Aucun" });
    none.addEventListener("click", function () { select([]); });
    var unusedBtn = el("button", { type: "button", class: "small", text: "Code : paquet non utilisé", disabled: "",
      title: "Dépôts dont tous les projets liés ont été analysés sans trouver d'import ni d'appel du paquet" });
    var usedBtn = el("button", { type: "button", class: "small", text: "Code : paquet utilisé", disabled: "",
      title: "Dépôts dont un projet lié importe ou appelle le paquet" });
    var verdicts = { used: [], unused: [] };
    unusedBtn.addEventListener("click", function () { select(verdicts.unused); });
    usedBtn.addEventListener("click", function () { select(verdicts.used); });

    var status = el("select", { "aria-label": "Statut à appliquer" }, [el("option", { value: "", text: "Décision de la CVE (retirer le statut propre)" })]);
    Object.keys(TRIAGE).forEach(function (k) { status.appendChild(el("option", { value: k, text: TRIAGE[k] })); });
    status.value = "not_exploitable";
    var note = el("input", { type: "text", maxlength: "2000", placeholder: "Justification : résultat de l'analyse du code, ticket…", "aria-label": "Note" });
    applyBtn.addEventListener("click", function () {
      var repos = checked();
      if (!repos.length) return;
      applyBtn.disabled = true;
      api("POST", "/api/v1/triage/" + encodeURIComponent(d.cve) + "/occurrences", { repositories: repos, status: status.value, note: note.value })
        .then(function (r) {
          tableStale = true;
          toast(r.changed + " occurrence(s) mise(s) à jour" + (status.value ? " : " + TRIAGE[status.value] : " : décision de la CVE") +
            (r.cve_status ? ". Toutes les occurrences ont ce statut : la CVE passe en « " + TRIAGE[r.cve_status] + " »." : ""), "ok");
          openDrawer(d.cve);
        })
        .catch(function (e) { toast("Échec de l'enregistrement : " + e.message, "danger"); refresh(); });
    });

    var node = section("Statut par occurrence (" + d.occurrences.length + ")", [
      el("p", { class: "hint", text: "Un statut posé ici remplace, pour ce dépôt d'image ou cette machine, la décision de la CVE. Quand toutes les occurrences ont le même statut, la CVE le prend aussi. Cochez-les, ou sélectionnez les dépôts d'après l'analyse du code ci-dessous." }),
      el("div", { class: "occ-tools" }, [all, none, unusedBtn, usedBtn, count]),
      list,
      el("div", { class: "occ-apply" }, [status, note, applyBtn])
    ]);
    refresh();
    return {
      node: node,
      select: select,
      usage: function (u) {
        verdicts = codeVerdicts(u);
        unusedBtn.disabled = !verdicts.unused.length;
        usedBtn.disabled = !verdicts.used.length;
        unusedBtn.textContent = "Code : paquet non utilisé (" + verdicts.unused.length + ")";
        usedBtn.textContent = "Code : paquet utilisé (" + verdicts.used.length + ")";
      }
    };
  }

  // Opens Microsoft 365 Copilot Chat in the user's browser with the question
  // prefilled; only the public CVE id and description leave Pathos.
  var COPILOT_MAX_DESC = 1800;

  function copilotLink(d) {
    var base = drawer.getAttribute("data-copilot");
    if (!base) return null;
    var text = d.description.length > COPILOT_MAX_DESC ? d.description.slice(0, COPILOT_MAX_DESC) + "…" : d.description;
    var question = "explique moi cette vulnérabilité: " + d.cve + "\n\n" + text;
    return el("a", {
      class: "button small copilot",
      href: base + "?q=" + encodeURIComponent(question),
      target: "_blank",
      rel: "noopener noreferrer",
      title: "Ouvrir Microsoft 365 Copilot avec la référence et la description de cette CVE",
      text: "Demander à Copilot"
    });
  }

  // ── CVSS / EPSS per source ─────────────────────────────────────────
  var SCORE_SOURCES = { aws: "AWS", defender: "Defender", enisa: "ENISA", cveorg: "cve.org", first: "FIRST", trivy: "Trivy" };
  var FINDING_SOURCES = { inspector: "AWS Inspector", defender_vm: "Defender VM", defender_cloud: "Defender for Cloud" };

  function sourcesText(list) {
    return (list || []).map(function (s) { return FINDING_SOURCES[s] || s; }).join(" · ");
  }

  function scoreSection(d) {
    var rows = d.scores.map(function (s) {
      var shown = (d.cvss_source === s.source ? " ✓" : "");
      var shownEpss = (d.epss_source === s.source ? " ✓" : "");
      return el("tr", {}, [
        el("td", { text: SCORE_SOURCES[s.source] || s.source }),
        el("td", { class: "num mono", title: s.cvss_vector || "", text: s.cvss !== null ? s.cvss.toFixed(1) + (s.cvss_version ? " (v" + s.cvss_version + ")" : "") + shown : "—" }),
        el("td", { class: "num mono", text: s.epss !== null ? (s.epss * 100).toFixed(2) + " %" + shownEpss : "—" }),
        el("td", { class: "mono small", text: s.source === "aws" ? "scan" : fmtDate(s.fetched_at) })
      ]);
    });
    var refresh = el("button", { type: "button", class: "small", text: "Rafraîchir", title: "Relit ENISA, cve.org et FIRST pour cette CVE" });
    refresh.disabled = !d.is_cve;
    refresh.addEventListener("click", function () {
      refresh.disabled = true;
      api("POST", "/api/v1/cves/" + encodeURIComponent(d.cve) + "/scores")
        .then(function () { tableStale = true; toast("Scores relus.", "ok"); openDrawer(d.cve); })
        .catch(function (e) { toast(e.message, "danger"); refresh.disabled = false; });
    });
    var sec = section("Scores CVSS et EPSS", [
      el("div", { class: "table-wrap" }, [el("table", { class: "data scores" }, [
        el("thead", {}, [el("tr", {}, [el("th", { text: "Source" }), el("th", { class: "num", text: "CVSS" }), el("th", { class: "num", text: "EPSS" }), el("th", { text: "Relevé" })])]),
        el("tbody", {}, rows)
      ])]),
      el("p", { class: "hint", text: "✓ = valeur affichée. " + (d.cvss_highest
        ? "CVSS : le plus élevé des sources (option d'administration)."
        : "CVSS : AWS, à défaut ENISA, puis cve.org.") + " EPSS : FIRST, à défaut ENISA, puis AWS." +
        (d.scores.length < 2 && d.is_cve ? " Pas encore de valeur d'ENISA ni de cve.org : cliquez « Rafraîchir »." : "") })
    ]);
    var h = sec.querySelector("h3");
    sec.replaceChild(el("div", { class: "d-section-head" }, [h.cloneNode(true), el("div", { class: "d-section-actions" }, [refresh])]), h);
    return sec;
  }

  function refreshAllScores(button) {
    button.disabled = true;
    api("POST", "/api/v1/scores/refresh")
      .then(function () { toast("Relecture des scores lancée.", "ok"); watchScores(button); })
      .catch(function (e) { toast(e.message, "danger"); button.disabled = false; });
  }

  function watchScores(button) {
    var timer = setInterval(function () {
      api("GET", "/api/v1/scores/refresh").then(function (p) {
        button.textContent = p.running ? "Scores : " + p.done + " / " + p.total : "Rafraîchir CVSS / EPSS";
        if (!p.running) {
          clearInterval(timer);
          toast("Scores relus pour " + p.total + " CVE.", "ok");
          setTimeout(function () { window.location.reload(); }, 800);
        }
      }).catch(function () { clearInterval(timer); button.disabled = false; });
    }, 2000);
  }

  function initScores() {
    var button = document.querySelector('[data-action="scores-refresh"]');
    if (!button) return;
    button.addEventListener("click", function () { refreshAllScores(button); });
    api("GET", "/api/v1/scores/refresh").then(function (p) {
      if (p.running) { button.disabled = true; watchScores(button); }
    }).catch(function () {});
  }

  function tile(label, value) {
    return el("div", { class: "tile" }, [el("div", { class: "tile-label", text: label }), el("div", { class: "tile-value", text: value })]);
  }

  function syncRow(cve, status, noteText) {
    document.querySelectorAll('td.triage-cell[data-triage="' + CSS.escape(cve) + '"]').forEach(function (cell) {
      var select = cell.querySelector("select");
      select.value = status;
      select.className = "triage-select status-" + (status || "none");
      cell.querySelector("input").value = noteText || "";
    });
  }

  function openDrawer(cve, row) {
    if (!drawer) return;
    if (drawer.hidden) lastFocus = document.activeElement;
    if (activeRow) activeRow.classList.remove("active");
    if (row) { activeRow = row; row.classList.add("active"); }
    drawer.hidden = false;
    if (scrim) scrim.hidden = false;
    document.body.classList.add("drawer-open");
    drawer.querySelector('[data-d="cve"]').textContent = cve;
    var body = drawer.querySelector('[data-d="body"]');
    body.textContent = "";
    body.appendChild(el("p", { class: "hint", text: "Chargement…" }));
    drawer.querySelector('[data-action="drawer-close"]').focus();
    api("GET", "/api/v1/cves/" + encodeURIComponent(cve))
      .then(renderDetail)
      .catch(function (e) {
        body.textContent = "";
        body.appendChild(el("p", { class: "alert danger", text: e.message }));
      });
  }

  function initRows() {
    document.addEventListener("click", function (event) {
      var link = event.target.closest(".cve-link[data-cve]");
      if (link) {
        openDrawer(link.getAttribute("data-cve"), link);
        return;
      }
      var row = event.target.closest("tr.clickable[data-cve]");
      if (!row || event.target.closest("a, button, input, select, textarea, label")) return;
      openDrawer(row.getAttribute("data-cve"), row);
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") closeDrawer();
      var row = event.target.closest && event.target.closest("tr.clickable[data-cve]");
      if (row && event.target === row && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        openDrawer(row.getAttribute("data-cve"), row);
      }
    });
    if (scrim) scrim.addEventListener("click", closeDrawer);
  }

  // ── scans ────────────────────────────────────────────────────────────
  function startScan(button) {
    button.disabled = true;
    api("POST", "/api/v1/scans")
      .then(function () {
        toast("Scan lancé.", "ok");
        setTimeout(function () { window.location.reload(); }, 1200);
      })
      .catch(function (e) {
        toast(e.status === 409 ? "Un scan est déjà en cours." : "Impossible de lancer le scan : " + e.message, "warn");
        button.disabled = false;
      });
  }

  function watchRunningScan() {
    if (!document.querySelector("[data-scan-running]")) return;
    var timer = setInterval(function () {
      api("GET", "/api/v1/scans").then(function (scans) {
        if (!scans.length || scans[0].status !== "running") {
          clearInterval(timer);
          window.location.reload();
        }
      }).catch(function () { clearInterval(timer); });
    }, 5000);
  }

  // ── SSO device flow ──────────────────────────────────────────────────
  var flowTimer = null;
  function showFlow(flow, message) {
    var banner = document.getElementById("sso-flow");
    if (!banner) return;
    banner.hidden = false;
    banner.querySelector('[data-flow="message"]').textContent = message;
    banner.querySelector('[data-flow="code"]').textContent = flow && flow.user_code ? flow.user_code : "";
    var link = banner.querySelector('[data-flow="link"]');
    if (flow && flow.verification_url && flow.verification_url.indexOf("https://") === 0) {
      link.href = flow.verification_url;
      link.hidden = false;
    } else {
      link.hidden = true;
    }
  }

  // Until AWS has handed out a code, there is nothing to validate yet.
  function flowMessage(flow) {
    return flow && flow.user_code
      ? "Validez le code dans le portail SSO (15 min max.)"
      : "Demande du code à AWS en cours…";
  }

  function pollFlow() {
    clearInterval(flowTimer);
    flowTimer = setInterval(function () {
      api("GET", "/api/v1/sso").then(function (s) {
        var f = s.flow;
        if (f.status === "running") {
          showFlow(f, flowMessage(f));
        } else if (f.status === "connected") {
          clearInterval(flowTimer);
          showFlow(null, "Session SSO établie.");
          toast("SSO connecté.", "ok");
          setTimeout(function () { window.location.reload(); }, 1000);
        } else {
          clearInterval(flowTimer);
          showFlow(null, "Échec : " + (f.error || f.status));
        }
      }).catch(function () { clearInterval(flowTimer); });
    }, 3000);
  }

  function ssoLogin(button) {
    button.disabled = true;
    showFlow(null, "Préparation de la connexion…");
    api("POST", "/api/v1/sso/login")
      .then(function (flow) {
        showFlow(flow, flowMessage(flow));
        pollFlow();
      })
      .catch(function (e) {
        if (e.status === 409) { pollFlow(); return; }
        showFlow(null, "Échec : " + e.message);
      })
      .finally(function () { button.disabled = false; });
  }

  // Images (and their containers) where one package path was found.
  function foundOn(p, d) {
    if (!p.found_on || !p.found_on.length) return null;
    var images = p.found_on.map(function (f) {
      return d.images.filter(function (i) { return i.hash === f.hash && i.repo === f.repo; })[0] || { repo: f.repo, hash: f.hash, tags: [], in_use: 0, containers: [] };
    });
    var containers = images.reduce(function (n, i) { return n + (i.in_use || 0); }, 0);
    return el("details", { class: "found-on" }, [
      el("summary", { text: "Trouvé sur " + images.length + " image(s) · " + containers + " conteneur(s)" }),
      el("ul", { class: "d-list" }, images.map(function (i) {
        return el("li", {}, [
          el("div", {}, [
            el("span", { class: "mono strong", text: i.repo }), " ",
            el("span", { class: "chip-list inline" }, i.tags.map(function (t) { return el("span", { class: "chip", text: t }); })), " ",
            el("span", { class: "hint", text: usageText(i) })
          ]),
          el("div", { class: "mono small", text: i.hash }),
          i.containers && i.containers.length
            ? el("ul", { class: "found-containers" }, i.containers.map(function (c) {
                return el("li", { class: "mono small", text: [c.cluster, c.group, c.container].filter(Boolean).join(" › ") +
                  " · tâche " + c.task + (c.launch_type ? " · " + c.launch_type : "") });
              }))
            : null
        ]);
      }))
    ]);
  }

  function usageText(image) {
    var parts = [image.in_use + " conteneur(s)"];
    if (image.lambdas && image.lambdas.length) parts.push("Lambda : " + image.lambdas.join(", "));
    return parts.join(" · ");
  }

  // ── clipboard ────────────────────────────────────────────────────────
  // The Clipboard API needs HTTPS (or localhost); plain HTTP on a LAN falls
  // back to a hidden textarea and execCommand.
  function copyText(text, done) {
    function fallback() {
      var area = el("textarea", { readonly: true, class: "visually-hidden" });
      area.value = text;
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      area.remove();
      if (ok) toast(done, "ok");
      else toast("Copie refusée par le navigateur.", "danger");
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { toast(done, "ok"); }).catch(fallback);
    } else {
      fallback();
    }
  }

  // ── diagnostic ───────────────────────────────────────────────────────
  function copyReport() {
    var pre = document.getElementById("diagnostic-report");
    if (pre) copyText(pre.textContent, "Rapport copié.");
  }

  // ── administration ───────────────────────────────────────────────────
  function reloadSoon(message) {
    toast(message, "ok");
    setTimeout(function () { window.location.reload(); }, 700);
  }

  function userAction(action, target) {
    var row = target.closest("tr[data-user]");
    if (!row) return;
    var name = row.getAttribute("data-user");
    var url = "/api/v1/admin/users/" + encodeURIComponent(name);
    var call;
    if (action === "user-password") {
      var password = window.prompt("Nouveau mot de passe pour « " + name + " » (ses sessions seront fermées) :");
      if (!password) return;
      call = api("PUT", url, { password: password }).then(function () { reloadSoon("Mot de passe changé."); });
    } else if (action === "user-admin") {
      var admin = target.getAttribute("data-admin") === "1";
      call = api("PUT", url, { admin: admin }).then(function () {
        reloadSoon(admin ? "« " + name + " » est administrateur." : "Rôle administrateur retiré.");
      });
    } else if (action === "user-delete") {
      if (!window.confirm("Supprimer le compte « " + name + " » ? Ses décisions de triage restent dans l'historique.")) return;
      call = api("DELETE", url).then(function () { reloadSoon("Compte supprimé."); });
    }
    target.disabled = true;
    call.catch(function (e) { toast(e.message, "danger"); }).finally(function () { target.disabled = false; });
  }

  function initAdmin() {
    var options = document.querySelector('form[data-form="options"]');
    if (options) {
      options.addEventListener("submit", function (event) {
        event.preventDefault();
        var button = options.querySelector('button[type="submit"]');
        button.disabled = true;
        api("PUT", "/api/v1/admin/options", {
          copilot: options.elements.copilot ? options.elements.copilot.checked : false,
          cvss_highest: options.elements.cvss_highest.checked,
          quality_gate: options.elements.quality_gate.checked,
          auto_triage_threshold: Math.max(0, Math.min(100, parseInt(options.elements.auto_triage_threshold.value, 10) || 0))
        })
          .then(function () { toast("Options enregistrées.", "ok"); })
          .catch(function (e) { toast(e.message, "danger"); })
          .finally(function () { button.disabled = false; });
      });
    }
    var create = document.querySelector('form[data-form="new-user"]');
    if (create) {
      create.addEventListener("submit", function (event) {
        event.preventDefault();
        var button = create.querySelector('button[type="submit"]');
        button.disabled = true;
        api("POST", "/api/v1/admin/users", {
          username: create.elements.username.value.trim(),
          password: create.elements.password.value,
          admin: create.elements.admin.checked
        })
          .then(function () { create.reset(); reloadSoon("Compte créé."); })
          .catch(function (e) { toast(e.message, "danger"); })
          .finally(function () { button.disabled = false; });
      });
    }
  }

  // ── SonarQube ────────────────────────────────────────────────────────
  function initSonar() {
    var form = document.querySelector('form[data-form="sonar"]');
    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var button = form.querySelector('button[type="submit"]');
        button.disabled = true;
        toast("Vérification auprès de SonarQube…");
        api("PUT", "/api/v1/admin/sonarqube", {
          url: form.elements.url.value,
          organization: form.elements.organization.value,
          token: form.elements.token.value,
          insecure_tls: form.elements.insecure_tls.checked
        })
          .then(function () { form.elements.token.value = ""; reloadSoon("Connexion SonarQube vérifiée et enregistrée."); })
          .catch(function (e) { toast(e.message, "danger"); })
          .finally(function () { button.disabled = false; });
      });
    }
    document.querySelectorAll("input.list-filter").forEach(function (input) {
      var select = input.parentNode.querySelector('select[name="' + input.getAttribute("data-filter") + '"]');
      if (!select) return;
      input.addEventListener("input", function () {
        var q = input.value.trim().toLowerCase();
        Array.prototype.forEach.call(select.options, function (o) {
          o.hidden = q !== "" && o.textContent.toLowerCase().indexOf(q) < 0;
        });
      });
    });
    var link = document.querySelector('form[data-form="link"]');
    if (link) {
      link.addEventListener("submit", function (event) {
        event.preventDefault();
        var repository = link.elements.repository.value, project = link.elements.project_key.value;
        if (!repository || !project) { toast("Choisissez une image et un projet.", "danger"); return; }
        var button = link.querySelector('button[type="submit"]');
        button.disabled = true;
        api("POST", "/api/v1/links", { repository: repository, project_key: project })
          .then(function () { reloadSoon("Lien ajouté."); })
          .catch(function (e) { toast(e.message, "danger"); })
          .finally(function () { button.disabled = false; });
      });
    }
  }

  // ── layers and link suggestions (spec 001) ──────────────────────────
  function initLayerRules() {
    var form = document.querySelector('form[data-form="layer-rule"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var e = form.elements;
      api("POST", "/api/v1/admin/layer-rules", {
        repository: e.repository.value, path_prefix: e.path_prefix.value,
        package_manager: e.package_manager.value, layer: e.layer.value, note: e.note.value
      }).then(function () { reloadSoon("Règle ajoutée : elle s'applique dès maintenant."); })
        .catch(function (err) { toast(err.message, "danger"); });
    });
  }

  function deleteLayerRule(target) {
    if (!window.confirm("Supprimer la règle n° " + target.getAttribute("data-id") + " ?")) return;
    api("DELETE", "/api/v1/admin/layer-rules/" + encodeURIComponent(target.getAttribute("data-id")))
      .then(function () { reloadSoon("Règle supprimée."); })
      .catch(function (e) { toast(e.message, "danger"); });
  }

  function refreshImageLayers(target) {
    target.disabled = true;
    api("POST", "/api/v1/image-layers")
      .then(function () { reloadSoon("Lecture des manifestes lancée."); })
      .catch(function (e) { toast(e.message, "danger"); target.disabled = false; });
  }

  var ORIGINS = { base: "image de base", application: "application", unknown: "inconnue" };

  function initImageLayers() {
    document.querySelectorAll("details[data-image-layers]").forEach(function (box) {
      box.addEventListener("toggle", function () {
        if (box.open && !box.getAttribute("data-loaded")) {
          box.setAttribute("data-loaded", "1");
          loadImageLayers(box);
        }
      });
    });
  }

  function loadImageLayers(box) {
    var target = box.querySelector(".image-layers");
    var hash = box.getAttribute("data-hash"), repo = box.getAttribute("data-repo");
    var layers = api("GET", "/api/v1/image-layers?hash=" + encodeURIComponent(hash))
      .then(function (r) {
        return el("table", { class: "layer-table" }, [
          el("thead", {}, [el("tr", {}, [el("th", { text: "N°" }), el("th", { text: "Couche" }), el("th", { text: "Origine" })])]),
          el("tbody", {}, r.layers.map(function (l) {
            return el("tr", {}, [
              el("td", { text: String(l.position + 1) }),
              el("td", { class: "mono small", text: l.digest.slice(0, 19) }),
              el("td", {}, [el("strong", { text: ORIGINS[l.origin] || l.origin }), " ", el("span", { class: "hint", text: l.reason })])
            ]);
          }))
        ]);
      })
      .catch(function (e) {
        return el("p", { class: "hint", text: e.status === 404 ? "Manifeste pas encore lu : il l'est après chaque scan, ou depuis Administration › Couches." : e.message });
      });
    var suggestions = api("GET", "/api/v1/link-suggestions?repository=" + encodeURIComponent(repo))
      .then(function (list) { return renderSuggestions(repo, list); })
      .catch(function (e) { return el("p", { class: "hint", text: e.message }); });
    Promise.all([layers, suggestions]).then(function (parts) {
      target.replaceChildren(el("h4", { text: "Origine des couches" }), parts[0], el("h4", { text: "Projets suggérés" }), parts[1]);
    });
  }

  function renderSuggestions(repo, list) {
    var open = list.filter(function (s) { return s.state === "proposed"; });
    if (!open.length) {
      return el("p", { class: "hint", text: list.length
        ? "Aucune nouvelle suggestion (les autres sont acceptées ou refusées)."
        : "Aucun artefact commun trouvé avec un projet SonarQube ou GitLab : rien à proposer. Les suggestions se calculent après une analyse des binaires et depuis Projets." });
    }
    return el("div", {}, open.map(function (s) {
      return el("div", { class: "suggestion" }, [
        el("div", {}, [
          el("strong", { text: s.project_name }), " ",
          el("span", { class: "tag", text: "score " + s.score }),
          el("ul", {}, s.evidence.map(function (ev) {
            return el("li", { text: ev.image_side + " ↔ " + ev.project_side + " (+" + ev.points + ")" });
          }))
        ]),
        el("div", { class: "actions" }, [
          el("button", { type: "button", class: "primary small", "data-action": "suggestion-accept", "data-repo": repo, "data-project": s.project_key, text: "Lier" }),
          el("button", { type: "button", class: "small", "data-action": "suggestion-reject", "data-repo": repo, "data-project": s.project_key, text: "Refuser" })
        ])
      ]);
    }));
  }

  // Projects page: all proposed links, and the refresh status.
  var suggestionsTimer = null;
  function initSuggestions() {
    var card = document.querySelector("[data-suggestions]");
    if (!card) return;
    var list = card.querySelector(".suggestions-list");
    clearTimeout(suggestionsTimer);
    Promise.all([api("GET", "/api/v1/link-suggestions/status"), api("GET", "/api/v1/link-suggestions")])
      .then(function (r) {
        var status = r[0], all = r[1], nodes = [];
        if (status.running) {
          nodes.push(el("p", { class: "hint", text: "Calcul en cours (lecture des manifestes des projets)…" }));
          suggestionsTimer = setTimeout(initSuggestions, 3000);
        } else if (status.finished_at) {
          nodes.push(el("p", { class: "hint", text: "Dernier calcul le " + status.finished_at.replace("T", " ").slice(0, 16) + " UTC" +
            (status.projects !== undefined ? " : " + status.projects + " projet(s) lus, " + status.repositories + " dépôt(s) comparés." : ".") }));
          if (status.error) nodes.push(el("div", { class: "alert danger", text: status.error }));
          (status.problems || []).forEach(function (p) { nodes.push(el("div", { class: "hint small", text: p })); });
        }
        var byRepo = {};
        all.forEach(function (s) { (byRepo[s.repository] = byRepo[s.repository] || []).push(s); });
        Object.keys(byRepo).forEach(function (repo) {
          nodes.push(el("h4", { class: "mono", text: repo }));
          nodes.push(renderSuggestions(repo, byRepo[repo]));
        });
        if (!all.length && !status.running) nodes.push(el("p", { class: "hint", text: "Aucune suggestion en attente." }));
        list.replaceChildren.apply(list, nodes);
      })
      .catch(function (e) { list.replaceChildren(el("p", { class: "hint", text: e.message })); });
  }

  function refreshSuggestions(target) {
    target.disabled = true;
    api("POST", "/api/v1/link-suggestions/refresh")
      .then(function () { toast("Calcul des suggestions lancé."); initSuggestions(); })
      .catch(function (e) { toast(e.message, "danger"); })
      .finally(function () { target.disabled = false; });
  }

  function decideSuggestion(action, target) {
    target.disabled = true;
    api("POST", "/api/v1/link-suggestions/decide", {
      repository: target.getAttribute("data-repo"), project_key: target.getAttribute("data-project"),
      decision: action === "suggestion-accept" ? "accept" : "reject"
    }).then(function () {
      toast(action === "suggestion-accept" ? "Lien créé : visible dans Projets." : "Suggestion refusée.", "ok");
      var row = target.closest(".suggestion");
      if (row) row.remove();
    }).catch(function (e) { toast(e.message, "danger"); target.disabled = false; });
  }

  // ── code browser ─────────────────────────────────────────────────────
  function codeIndex(target) {
    target.disabled = true;
    var force = target.getAttribute("data-force") === "1";
    api("POST", "/api/v1/code/index", { project: target.getAttribute("data-project"), force: force })
      .then(function () { reloadSoon(force ? "Relecture complète lancée." : "Mise à jour de l'index lancée."); })
      .catch(function (e) { toast(e.message, "danger"); target.disabled = false; });
  }

  // While an index is being built, refresh the page until it is done.
  function pollIndex() {
    if (document.querySelector("[data-index-running]")) {
      setTimeout(function () { window.location.reload(); }, 4000);
    }
  }

  // ── GitLab ───────────────────────────────────────────────────────────
  function initGitlab() {
    var form = document.querySelector('form[data-form="gitlab"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      toast("Vérification auprès de GitLab…");
      api("PUT", "/api/v1/admin/gitlab", {
        url: form.elements.url.value,
        token: form.elements.token.value,
        insecure_tls: form.elements.insecure_tls.checked
      })
        .then(function () { form.elements.token.value = ""; reloadSoon("Connexion GitLab vérifiée et enregistrée."); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  function gitlabAction(action, target) {
    if (action === "gitlab-test") {
      target.disabled = true;
      api("POST", "/api/v1/admin/gitlab/test")
        .then(function (r) { toast("GitLab " + r.version + " joignable (compte " + r.user + ") : " + r.projects + " projet(s) visible(s).", "ok"); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { target.disabled = false; });
    } else if (action === "gitlab-clear") {
      if (!window.confirm("Effacer la connexion GitLab ? Les liens image ↔ projet sont conservés.")) return;
      api("DELETE", "/api/v1/admin/gitlab").then(function () { reloadSoon("Connexion effacée."); })
        .catch(function (e) { toast(e.message, "danger"); });
    }
  }

  // ── Gitea ────────────────────────────────────────────────────────────
  function initGitea() {
    var form = document.querySelector('form[data-form="gitea"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      toast("Vérification auprès de Gitea…");
      api("PUT", "/api/v1/admin/gitea", {
        url: form.elements.url.value,
        token: form.elements.token.value,
        insecure_tls: form.elements.insecure_tls.checked
      })
        .then(function () { form.elements.token.value = ""; reloadSoon("Connexion Gitea vérifiée et enregistrée."); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  function giteaAction(action, target) {
    if (action === "gitea-test") {
      target.disabled = true;
      api("POST", "/api/v1/admin/gitea/test")
        .then(function (r) { toast("Gitea " + r.version + " joignable (compte " + r.user + ") : " + r.projects + " dépôt(s) visible(s).", "ok"); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { target.disabled = false; });
    } else if (action === "gitea-clear") {
      if (!window.confirm("Effacer la connexion Gitea ? Les liens image ↔ dépôt sont conservés.")) return;
      api("DELETE", "/api/v1/admin/gitea").then(function () { reloadSoon("Connexion effacée."); })
        .catch(function (e) { toast(e.message, "danger"); });
    }
  }

  // ── Champs des connexions : secret affichable, URL par défaut ───────────
  function initSecretFields() {
    document.querySelectorAll("input[data-reveal]").forEach(function (input) {
      var wrap = document.createElement("span");
      wrap.className = "secret-field";
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);
      var button = document.createElement("button");
      button.type = "button";
      button.className = "secret-toggle";
      // Œil barré : valeur masquée ; œil ouvert : valeur visible.
      var paint = function (shown) {
        button.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
          '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>' +
          (shown ? "" : '<line x1="3" y1="3" x2="21" y2="21"/>') + "</svg>";
        button.setAttribute("aria-label", shown ? "Masquer la valeur" : "Afficher la valeur");
        button.title = button.getAttribute("aria-label");
        button.setAttribute("aria-pressed", shown ? "true" : "false");
      };
      paint(false);
      button.addEventListener("click", function (event) {
        event.preventDefault();
        var shown = input.type === "password";
        input.type = shown ? "text" : "password";
        paint(shown);
        input.focus();
      });
      wrap.appendChild(button);
    });
  }

  // Sans connexion enregistrée, l'URL reprend le dernier essai de la session
  // (sessionStorage), sinon l'adresse du service en ligne.
  function initRememberedUrls() {
    document.querySelectorAll("input[data-remember]").forEach(function (input) {
      var key = "pathos.url." + input.dataset.remember;
      if (input.dataset.stored !== "true") {
        var last = null;
        try { last = window.sessionStorage.getItem(key); } catch (e) { /* stockage indisponible */ }
        input.value = last || input.dataset.default || "";
      }
      input.form.addEventListener("submit", function () {
        try { window.sessionStorage.setItem(key, input.value.trim()); } catch (e) { /* stockage indisponible */ }
      }, true);
    });
  }

  // ── Microsoft Defender ─────────────────────────────────────────────────
  function lines(value) {
    return value.split(/[\n,;]+/).map(function (v) { return v.trim(); }).filter(Boolean);
  }

  function defenderScope(form) {
    var kinds = [];
    if (form.elements.kind_server.checked) kinds.push("server");
    if (form.elements.kind_workstation.checked) kinds.push("workstation");
    return {
      groups: lines(form.elements.groups.value),
      tags: lines(form.elements.tags.value),
      kinds: kinds,
      os: lines(form.elements.os.value),
      name_patterns: lines(form.elements.name_patterns.value),
      include: lines(form.elements.include.value),
      exclude: lines(form.elements.exclude.value)
    };
  }

  function scopeEmpty(scope) {
    return Object.keys(scope).every(function (k) { return !scope[k].length; });
  }

  function initDefender() {
    var form = document.querySelector('form[data-form="defender"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var scope = defenderScope(form);
      var all = form.elements.scope_confirmed_all;
      if (form.elements.machines.checked && scopeEmpty(scope) && !all.checked) {
        var known = form.querySelector(".defender-preview").getAttribute("data-total");
        if (!window.confirm("Aucune règle de périmètre : importer tout le parc de machines" + (known ? " (" + known + " machines)" : "") + " ?")) return;
        all.checked = true;
      }
      var button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      toast("Vérification auprès d'Entra ID…");
      api("PUT", "/api/v1/admin/defender", {
        tenant_id: form.elements.tenant_id.value,
        client_id: form.elements.client_id.value,
        secret: form.elements.secret.value,
        machines: form.elements.machines.checked,
        images: form.elements.images.checked,
        subscriptions: lines(form.elements.subscriptions.value),
        scope: scope,
        scope_confirmed_all: all.checked,
        enabled: form.elements.enabled.checked
      })
        .then(function () { form.elements.secret.value = ""; reloadSoon("Connexion Microsoft vérifiée et enregistrée."); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  function testLine(label, t) {
    if (!t) return null;
    var text = t.ok ? label + " : lisible (" + t.count + ")" : label + " : " + (t.missing.length ? "droit manquant : " + t.missing.join(", ") : "illisible");
    return el("li", { class: t.ok ? "ok-text" : "warn-text" }, [text, t.error && !t.missing.length ? el("div", { class: "hint", text: t.error }) : null]);
  }

  function defenderAction(action, target) {
    var form = document.querySelector('form[data-form="defender"]');
    if (action === "defender-test") {
      var out = form.querySelector(".defender-test");
      target.disabled = true;
      out.textContent = "Test en cours…";
      api("POST", "/api/v1/admin/defender/test")
        .then(function (r) {
          out.textContent = "";
          out.appendChild(el("ul", { class: "test-report" }, [
            el("li", { text: "Tenant " + r.tenant + " : application acceptée par Entra ID" }),
            testLine("Machines", r.machines),
            testLine("Abonnements Azure", r.images),
            r.subscriptions.length ? el("li", { class: "hint", text: "Abonnements visibles : " + r.subscriptions.map(function (s) { return s.name + " (" + s.id + ")"; }).join(", ") }) : null
          ]));
        })
        .catch(function (e) { out.textContent = ""; toast(e.message, "danger"); })
        .finally(function () { target.disabled = false; });
    } else if (action === "defender-preview") {
      var box = form.querySelector(".defender-preview");
      api("POST", "/api/v1/admin/defender/preview", { scope: defenderScope(form) })
        .then(function (p) {
          box.setAttribute("data-total", p.total);
          box.textContent = "";
          if (!p.total) { box.textContent = "Aucune machine connue : lancez « Tester » ou une synchronisation pour lire le parc."; return; }
          box.appendChild(el("div", {}, [el("strong", { text: p.kept + " machine(s) retenue(s) sur " + p.total }),
            p.sample.length ? " : " + p.sample.join(", ") + (p.kept > p.sample.length ? "…" : "") : ""]));
          var known = [["Groupes connus", p.groups], ["Étiquettes connues", p.tags], ["Systèmes connus", p.os]].filter(function (k) { return k[1].length; });
          known.forEach(function (k) { box.appendChild(el("div", { class: "hint", text: k[0] + " : " + k[1].join(", ") })); });
        })
        .catch(function (e) { toast(e.message, "danger"); });
    } else if (action === "defender-sync") {
      target.disabled = true;
      api("POST", "/api/v1/admin/defender/sync")
        .then(function () { toast("Synchronisation lancée : le journal se met à jour dans quelques instants.", "ok"); setTimeout(function () { window.location.reload(); }, 5000); })
        .catch(function (e) { toast(e.message, "danger"); target.disabled = false; });
    } else if (action === "defender-clear") {
      if (!window.confirm("Effacer la connexion Microsoft ? Les constats déjà importés restent jusqu'à la prochaine synchronisation.")) return;
      api("DELETE", "/api/v1/admin/defender").then(function () { reloadSoon("Connexion effacée."); })
        .catch(function (e) { toast(e.message, "danger"); });
    }
  }

  function sonarAction(action, target) {
    if (action === "sonar-test") {
      target.disabled = true;
      api("POST", "/api/v1/admin/sonarqube/test")
        .then(function (r) { toast("SonarQube " + r.version + " joignable : " + r.projects + " projet(s) visible(s).", "ok"); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { target.disabled = false; });
    } else if (action === "sonar-clear") {
      if (!window.confirm("Effacer la connexion SonarQube ? Les liens image ↔ projet sont conservés.")) return;
      api("DELETE", "/api/v1/admin/sonarqube").then(function () { reloadSoon("Connexion effacée."); })
        .catch(function (e) { toast(e.message, "danger"); });
    } else if (action === "link-delete") {
      var row = target.closest("tr[data-link]");
      if (!row || !window.confirm("Supprimer ce lien ?")) return;
      api("DELETE", "/api/v1/links/" + encodeURIComponent(row.getAttribute("data-link")))
        .then(function () { reloadSoon("Lien supprimé."); })
        .catch(function (e) { toast(e.message, "danger"); });
    }
  }

  // ── network checks ───────────────────────────────────────────────────
  function initNetwork() {
    var form = document.querySelector('form[data-form="network"]');
    if (!form) return;
    var out = document.getElementById("net-results");
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var targets = form.elements.targets.value.split("\n").map(function (t) { return t.trim(); })
        .filter(function (t) { return t !== ""; });
      var button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      out.replaceChildren(el("p", { class: "hint", text: "Tests en cours (jusqu'à 30 s par cible)…" }));
      api("POST", "/api/v1/admin/network/check", { targets: targets })
        .then(function (r) { renderNetwork(out, r); })
        .catch(function (e) { out.replaceChildren(); toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  function netChecks(checks) {
    return el("ul", { class: "net-checks" }, checks.map(function (c) {
      var item = el("li", { class: c.ok ? "ok" : "ko" }, [
        el("span", { class: "pill " + (c.ok ? "st-ok" : "st-danger"), text: c.ok ? "OK" : "KO" }),
        el("strong", { text: c.label }),
        el("span", { class: "hint", text: c.ms + " ms" }),
        el("div", { class: "mono small", text: c.detail })
      ]);
      if (c.hint) item.appendChild(el("div", { class: "net-hint", text: "→ " + c.hint }));
      return item;
    }));
  }

  function renderNetwork(out, r) {
    var nodes = [];
    var resolvers = r.proxy.resolvers.length ? r.proxy.resolvers.join(", ") : "inconnu";
    nodes.push(el("section", { class: "card" }, [
      el("div", { class: "card-bar", text: "Proxy et DNS du conteneur" }),
      el("div", { class: "card-body stack" }, [
        el("p", { class: "hint", text: "Serveurs DNS : " + resolvers }),
        netChecks(r.proxy.checks)
      ])
    ]));
    r.targets.forEach(function (t) {
      var failed = t.checks.filter(function (c) { return !c.ok; }).length;
      nodes.push(el("section", { class: "card" }, [
        el("div", { class: "card-bar row-head" }, [
          el("span", { class: "mono", text: t.url }),
          el("span", { class: "hint", text: "Pathos passe par : " + (t.proxy || "accès direct") + (failed ? " · " + failed + " échec(s)" : "") })
        ]),
        el("div", { class: "card-body" }, [netChecks(t.checks)])
      ]));
    });
    out.replaceChildren.apply(out, nodes);
  }

  // ── scan settings ────────────────────────────────────────────────────
  function initSettings() {
    var form = document.querySelector('form[data-form="settings"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = form.querySelector('button[type="submit"]');
      var scope = form.querySelector('input[name="scope"]:checked');
      button.disabled = true;
      api("PUT", "/api/v1/settings", { region: form.elements.region.value, scope: scope ? scope.value : "in_use" })
        .then(function () { toast("Paramètres enregistrés : ils s'appliquent au prochain scan.", "ok"); })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  // ── fallback keys ────────────────────────────────────────────────────
  function initFallback() {
    var form = document.querySelector('form[data-form="fallback"]');
    if (!form) return;
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      toast("Validation auprès d'AWS STS…");
      api("PUT", "/api/v1/fallback-credentials", {
        access_key_id: form.elements.access_key_id.value,
        secret_access_key: form.elements.secret_access_key.value,
        session_token: form.elements.session_token.value
      })
        .then(function () {
          form.reset();
          toast("Clés validées et enregistrées.", "ok");
          setTimeout(function () { window.location.reload(); }, 800);
        })
        .catch(function (e) { toast(e.message, "danger"); })
        .finally(function () { button.disabled = false; });
    });
  }

  // Projects page: the SonarQube project of a GitLab or Gitea repository.
  function saveGateKey(button) {
    var row = button.closest("tr[data-gate]");
    var project = row.getAttribute("data-gate");
    var key = row.querySelector('select[name="sonar_key"]').value;
    button.disabled = true;
    api("PUT", "/api/v1/code/quality-gate", { project: project, sonar_key: key })
      .then(function () {
        delete gateCache[project];
        toast(key ? "Projet SonarQube enregistré." : "Correspondance automatique rétablie.", "ok");
      })
      .catch(function (e) { toast(e.message, "danger"); })
      .finally(function () { button.disabled = false; });
  }

  // ── actions ──────────────────────────────────────────────────────────
  function initActions() {
    document.addEventListener("click", function (event) {
      var target = event.target.closest("[data-action]");
      if (!target) return;
      var action = target.getAttribute("data-action");
      if (action === "theme") toggleTheme();
      else if (action === "logout") logout();
      else if (action === "drawer-close") closeDrawer();
      else if (action === "scan") startScan(target);
      else if (action === "sso-login") ssoLogin(target);
      else if (action === "print") window.print();
      else if (action === "copy-report") copyReport();
      else if (action.indexOf("user-") === 0) userAction(action, target);
      else if (action.indexOf("sonar-") === 0 || action === "link-delete") sonarAction(action, target);
      else if (action.indexOf("gitlab-") === 0) gitlabAction(action, target);
      else if (action.indexOf("gitea-") === 0) giteaAction(action, target);
      else if (action.indexOf("defender-") === 0) defenderAction(action, target);
      else if (action === "code-index") codeIndex(target);
      else if (action === "gate-key-save") saveGateKey(target);
      else if (action === "layer-rule-delete") deleteLayerRule(target);
      else if (action === "image-layers-refresh") refreshImageLayers(target);
      else if (action === "suggestions-refresh") refreshSuggestions(target);
      else if (action === "suggestion-accept" || action === "suggestion-reject") decideSuggestion(action, target);
      else if (action === "sso-logout") {
        api("DELETE", "/api/v1/sso").then(function () { window.location.reload(); })
          .catch(function (e) { toast(e.message, "danger"); });
      } else if (action === "fallback-clear") {
        api("DELETE", "/api/v1/fallback-credentials").then(function () { window.location.reload(); })
          .catch(function (e) { toast(e.message, "danger"); });
      }
    });
  }

  // ── code coloring ─────────────────────────────────────────────────────
  // highlight.js (loaded on code pages only) tokenizes; its token tree is then
  // rebuilt with the DOM API, one fragment per source line — never its HTML.
  var HL_EXT = {
    yml: "yaml", toml: "ini", cfg: "ini", conf: "ini", env: "properties",
    mjs: "javascript", cjs: "javascript", jsx: "javascript", tsx: "typescript",
    vue: "xml", html: "xml", htm: "xml", svg: "xml", csproj: "xml", xsd: "xml",
    h: "c", hpp: "cpp", cc: "cpp", ps1: "powershell", psm1: "powershell",
    kts: "kotlin", gradle: "gradle", sh: "bash", zsh: "bash", tf: "ini", hcl: "ini"
  };
  var HL_MAX = 1000000;

  function hlLanguage(path) {
    var name = (path || "").split("/").pop().toLowerCase();
    if (name === "dockerfile" || name.indexOf("dockerfile.") === 0 || /\.dockerfile$/.test(name)) return "dockerfile";
    if (name === "makefile" || name === "gnumakefile") return "makefile";
    if (name === "jenkinsfile") return "groovy";
    var dot = name.lastIndexOf(".");
    if (dot < 0) return null;
    var ext = name.slice(dot + 1);
    var lang = HL_EXT[ext] || ext;
    return window.hljs.getLanguage(lang) ? lang : null;
  }

  function hlClass(scope) {
    var head = scope.split(".")[0];
    return scope === head ? "hljs-" + head : "hljs-" + head + " hljs-" + scope.replace(/\./g, "-");
  }

  // Source text → one DocumentFragment per line, or null when not colorable.
  function hlLines(text, lang) {
    var result;
    try { result = window.hljs.highlight(text, { language: lang, ignoreIllegals: true }); }
    catch (e) { return null; }
    var root = result._emitter && result._emitter.rootNode;
    if (!root) return null;
    var lines = [document.createDocumentFragment()];
    (function walk(node, cls) {
      if (typeof node === "string") {
        node.split("\n").forEach(function (part, i) {
          if (i > 0) lines.push(document.createDocumentFragment());
          if (!part) return;
          var cur = lines[lines.length - 1];
          cur.appendChild(cls ? el("span", { class: cls, text: part }) : document.createTextNode(part));
        });
        return;
      }
      var own = node.scope && node.scope.indexOf("language:") !== 0 ? hlClass(node.scope) : cls;
      (node.children || []).forEach(function (c) { walk(c, own); });
    })(root, null);
    return lines;
  }

  // Option of the code page: show Markdown, images, PDF… as code (a cookie read by the server).
  function initCodeSourceOnly() {
    var box = document.querySelector('[data-action="code-source-only"]');
    if (!box) return;
    box.addEventListener("change", function () {
      document.cookie = "pathos_code_view=" + (box.checked ? "source" : "rendered") +
        "; path=/code; max-age=31536000; SameSite=Lax" + (location.protocol === "https:" ? "; Secure" : "");
      toast(box.checked ? "Tous les fichiers s'affichent comme du code." : "Markdown, images et PDF s'affichent rendus.", "ok");
    });
  }

  function initHighlight() {
    if (!window.hljs) return;
    var view = document.querySelector(".code-view[data-hl]");
    if (view) {
      var lang = hlLanguage(view.getAttribute("data-hl"));
      var cells = view.querySelectorAll("td.src");
      var text = Array.prototype.map.call(cells, function (td) { return td.textContent; }).join("\n");
      var lines = lang && text.length <= HL_MAX ? hlLines(text, lang) : null;
      if (lines && lines.length === cells.length) {
        Array.prototype.forEach.call(cells, function (td, i) {
          td.textContent = "";
          td.appendChild(lines[i]);
        });
        view.classList.add("hl");
      }
    }
    document.querySelectorAll(".code-results [data-hl]").forEach(function (span) {
      var lang = hlLanguage(span.getAttribute("data-hl"));
      var lines = lang ? hlLines(span.textContent, lang) : null;
      if (!lines || lines.length !== 1) return;
      span.textContent = "";
      span.appendChild(lines[0]);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    applyBars();
    initActions();
    initTriageCells();
    initRows();
    initScores();
    initFallback();
    initSettings();
    initAdmin();
    initSecretFields();
    initRememberedUrls();
    initSonar();
    initNetwork();
    initGitlab();
    initGitea();
    initDefender();
    initLayerRules();
    initImageLayers();
    initSuggestions();
    initHighlight();
    initDiagrams();
    initCodeSourceOnly();
    initOrgSwitch();
    initOrg();
    initEntities();
    initDirectories();
    initPlatform();
    initAudit();
    initSources();
    initTokens();
    initDashboard();
    initMachines();
    initApplications();
    initOverrides();
    initContextDefaults();
    initRiskSettings();
    pollIndex();
    watchRunningScan();
  });
})();
