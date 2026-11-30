(function(){
"use strict";

/* ============================================================
   DATA
   Each command: name, desc, usage, example (optional), legacy
   (optional: { note, replacement }) for tooling that has been
   superseded since the original list was written.
   ============================================================ */
var DATA = [
  {
    id:"network", label:"Network Recon & Scanning", dot:"var(--accent)",
    desc:"Discover hosts, open ports and running services.",
    commands:[
      {name:"nmap", desc:"The baseline network mapper and port scanner.", usage:"nmap [options] <target>", example:"nmap -sS -sV -O -p- 10.10.10.5"},
      {name:"rustscan", desc:"Very fast async port scanner; pipes open ports straight into nmap for service detection.", usage:"rustscan -a <target> -- -sV -sC", example:"rustscan -a 10.10.10.5 -- -A", modern:true},
      {name:"masscan", desc:"Internet-scale async scanner for sweeping huge ranges fast.", usage:"masscan -p<ports> <target/range> --rate <pps>", example:"masscan -p0-65535 10.10.10.0/24 --rate 10000"},
      {name:"netcat (nc)", desc:"TCP/UDP swiss-army knife: banner grabs, listeners, file transfer.", usage:"nc -nv <ip> <port>", example:"nc -nlvp 4444   # listener"},
      {name:"ss", desc:"Modern socket/connection inspector.", usage:"ss -tulnp", legacy:{note:"netstat ships unmaintained on most distros (net-tools is effectively frozen).", replacement:"ss"}},
      {name:"tcpdump", desc:"Command-line packet capture with BPF filters.", usage:"tcpdump -i <iface> -w capture.pcap '<filter>'", example:"tcpdump -i eth0 -w cap.pcap 'port 443'"},
      {name:"tshark", desc:"CLI companion to Wireshark for scripted packet analysis.", usage:"tshark -i <iface> -Y \"<display filter>\"", example:"tshark -i eth0 -Y \"http.request\""}
    ]
  },
  {
    id:"web", label:"Web Application Security", dot:"var(--accent-2)",
    desc:"Fuzz, scan and exploit HTTP(S) applications.",
    commands:[
      {name:"Burp Suite", desc:"Intercepting proxy plus Scanner and Intruder for manual and automated web testing.", usage:"Launch GUI → set browser proxy to 127.0.0.1:8080"},
      {name:"ffuf", desc:"Fast Go-based fuzzer for directories, vhosts and parameters.", usage:"ffuf -w <wordlist> -u https://target/FUZZ", example:"ffuf -w common.txt -u https://target/FUZZ -mc 200,301,403", legacy:{note:"dirb/DirBuster haven't meaningfully changed in years and are far slower.", replacement:"ffuf or gobuster"}},
      {name:"gobuster", desc:"Go-based directory, DNS and vhost brute-forcer.", usage:"gobuster dir -u <url> -w <wordlist> -x php,txt"},
      {name:"nuclei", desc:"Template-driven scanner covering thousands of community CVE and misconfig checks — the current default for fast triage.", usage:"nuclei -u <target> -t <templates>", example:"nuclei -u https://target -t cves/ -severity high,critical", modern:true},
      {name:"sqlmap", desc:"Automated detection and exploitation of SQL injection.", usage:"sqlmap -u \"<url>\" --batch [flags]", example:"sqlmap -u \"https://target/item?id=1\" --dbs --batch"},
      {name:"nikto", desc:"Scans a web server for known-bad files, outdated software and misconfigurations.", usage:"nikto -h <target>"},
      {name:"subfinder + httpx", desc:"Modern recon chain: enumerate subdomains, then probe them for live hosts and tech.", usage:"subfinder -d <domain> | httpx -title -tech-detect", modern:true}
    ]
  },
  {
    id:"crypto", label:"Passwords & Cryptography", dot:"var(--accent)",
    desc:"Crack, encrypt, decode and inspect.",
    commands:[
      {name:"hashcat", desc:"GPU-accelerated password recovery across hundreds of hash modes.", usage:"hashcat -m <mode> -a 0 hash.txt wordlist.txt", example:"hashcat -m 1000 -a 0 ntlm.txt rockyou.txt"},
      {name:"John the Ripper", desc:"CPU cracker, strong for file-format hashes via the *2john helper scripts.", usage:"john --wordlist=<wordlist> hash.txt", example:"zip2john secret.zip > z.hash && john z.hash"},
      {name:"Hydra", desc:"Online network login brute-forcer for SSH, RDP, HTTP forms and more.", usage:"hydra -l <user> -P <list> <service>://<target>", example:"hydra -l admin -P pass.txt ssh://10.10.10.5"},
      {name:"openssl", desc:"Certificate, cipher and encryption toolkit.", usage:"openssl s_client -connect <host>:443 -servername <host>", example:"openssl enc -aes-256-cbc -in file -out file.enc"},
      {name:"gpg", desc:"File and message encryption, signing and verification.", usage:"gpg -c <file>", example:"gpg --verify file.sig file"},
      {name:"CyberChef", desc:"Browser-based \"cyber Swiss Army knife\" for chaining encode/decode/hash/crypto operations.", usage:"gchq.github.io/CyberChef — build a recipe, drop in data", modern:true}
    ]
  },
  {
    id:"forensics", label:"Digital Forensics & IR", dot:"var(--accent-2)",
    desc:"Image, analyze and reconstruct evidence.",
    commands:[
      {name:"Volatility 3", desc:"Memory forensics framework — process lists, network state, injected code from a RAM dump.", usage:"vol3 -f <dump> windows.pslist", legacy:{note:"Volatility 2 is no longer in active development and relies on manual OS profiles.", replacement:"Volatility 3 (auto-detects symbols, Python 3 native)"}},
      {name:"Autopsy / Sleuth Kit", desc:"GUI for disk-image timeline analysis, file recovery and keyword search.", usage:"Load an image → run an ingest module"},
      {name:"dc3dd", desc:"Forensic bit-for-bit disk imaging with hashing built in.", usage:"dc3dd if=/dev/sdb of=evidence.img hash=sha256 log=image.log"},
      {name:"exiftool", desc:"Reads and edits file metadata — EXIF, GPS, authorship — useful for evidence and OSINT alike.", usage:"exiftool -a -G1 <file>", example:"exiftool -a -G1 photo.jpg"},
      {name:"KAPE", desc:"Fast, targeted collection and processing of Windows forensic artifacts for triage at scale.", usage:"kape.exe --tsource C: --target !SANS_Triage --tdest .\\out", modern:true},
      {name:"Velociraptor", desc:"Endpoint visibility and DFIR tool for live hunts across an entire fleet.", usage:"Deploy agents → run a VQL hunt from the server UI", modern:true}
    ]
  },
  {
    id:"malware", label:"Malware Analysis & RE", dot:"var(--accent)",
    desc:"Disassemble, debug and classify binaries.",
    commands:[
      {name:"Ghidra", desc:"NSA's free disassembler and decompiler — the de facto standard free RE suite today.", usage:"Import binary → auto-analyze → read decompiled output", modern:true},
      {name:"IDA Free / IDA Pro", desc:"Industry-standard disassembler and debugger; the free edition covers x86/x64.", usage:"Open binary → Graph view / Hex view"},
      {name:"radare2 / Cutter", desc:"Open-source RE framework; Cutter gives it a Ghidra-style GUI.", usage:"r2 -A <binary>"},
      {name:"YARA", desc:"Pattern-matching rules for identifying and classifying malware families.", usage:"yara <rule.yar> <sample>"},
      {name:"CAPE Sandbox", desc:"Automated detonation sandbox with config/IOC extraction.", usage:"Submit sample via CAPE web UI or API", legacy:{note:"The original Cuckoo Sandbox project is effectively unmaintained.", replacement:"CAPE (a maintained Cuckoo fork) or a hosted sandbox like ANY.RUN"}},
      {name:"x64dbg", desc:"Free, open-source user-mode debugger for Windows binaries.", usage:"Attach or open target → set breakpoints → step"}
    ]
  },
  {
    id:"ad", label:"Active Directory & Post-Exploitation", dot:"var(--accent-2)",
    desc:"Enumerate and move through a compromised domain.",
    commands:[
      {name:"BloodHound", desc:"Graphs AD trust and permission relationships to surface attack paths to Domain Admin.", usage:"Collect with SharpHound → explore the graph in BloodHound"},
      {name:"NetExec (nxc)", desc:"Swiss-army tool for AD/SMB/WinRM enumeration and credential spraying.", usage:"nxc smb <targets> -u <users> -p <passwords>", legacy:{note:"CrackMapExec's repository was archived in 2023.", replacement:"NetExec — same workflow, actively maintained"}},
      {name:"Impacket", desc:"Python toolset for protocol-level AD attacks: secretsdump, psexec, Kerberoasting.", usage:"python secretsdump.py <domain>/<user>:<pass>@<target>"},
      {name:"Mimikatz", desc:"Extracts credentials and tickets from LSASS memory on Windows.", usage:"sekurlsa::logonpasswords"},
      {name:"Responder", desc:"Poisons LLMNR/NBT-NS/mDNS on the local segment to capture authentication hashes.", usage:"responder -I <iface> -wrf"},
      {name:"PowerView / SharpView", desc:"AD enumeration (users, groups, ACLs, trusts) from a compromised host.", usage:"Get-DomainUser -SPN   # example PowerView cmdlet"}
    ]
  },
  {
    id:"cloud", label:"Cloud Security", dot:"var(--accent)",
    desc:"Audit and assess AWS, Azure, GCP and containers.",
    commands:[
      {name:"ScoutSuite", desc:"Multi-cloud security posture auditor across AWS, Azure and GCP.", usage:"scout aws   # or azure / gcp", modern:true},
      {name:"Prowler", desc:"CIS benchmark and best-practice auditor for AWS, Azure, GCP and Kubernetes.", usage:"prowler aws", modern:true},
      {name:"Pacu", desc:"AWS exploitation framework for post-compromise assessment of a cloud account.", usage:"Launch Pacu CLI → set_regions → run modules"},
      {name:"Trivy", desc:"Scans container images and IaC for vulnerabilities and misconfigurations.", usage:"trivy image <image:tag>", example:"trivy image myapp:latest", modern:true},
      {name:"TruffleHog", desc:"Scans repos and commit history for leaked keys and secrets.", usage:"trufflehog git file://./repo", modern:true}
    ]
  },
  {
    id:"osint", label:"OSINT & Wireless", dot:"var(--accent-2)",
    desc:"Open-source intelligence and over-the-air assessments.",
    commands:[
      {name:"theHarvester", desc:"Gathers emails, subdomains and hosts from public sources and search engines.", usage:"theHarvester -d <domain> -b all"},
      {name:"Maltego", desc:"Visual link-analysis platform for mapping relationships between OSINT entities.", usage:"Launch a transform set against a seed entity"},
      {name:"Shodan", desc:"Search engine for internet-connected devices and exposed services.", usage:"shodan search \"<query>\"", example:"shodan search \"apache country:US\""},
      {name:"aircrack-ng suite", desc:"Wi-Fi capture and WEP/WPA-PSK cracking toolkit.", usage:"airodump-ng <iface> → aircrack-ng -w <wordlist> <capture>"},
      {name:"Wifite", desc:"Automates the aircrack-ng workflow for auditing nearby networks.", usage:"wifite --kill"},
      {name:"Kismet", desc:"Wireless network detector, sniffer and intrusion-detection engine.", usage:"kismet -c <iface>"}
    ]
  }
];

var RESOURCES = [
  {name:"TryHackMe", url:"https://tryhackme.com", desc:"Guided, beginner-friendly rooms across every topic above."},
  {name:"Hack The Box", url:"https://www.hackthebox.com", desc:"Realistic machines and an academy track for deeper practice."},
  {name:"PortSwigger Web Security Academy", url:"https://portswigger.net/web-security", desc:"Free, authoritative labs for web application security."},
  {name:"OWASP", url:"https://owasp.org", desc:"Top 10, Testing Guide and community-maintained standards."},
  {name:"SANS / GIAC", url:"https://www.sans.org", desc:"Formal training and industry-recognized certifications."},
  {name:"picoCTF", url:"https://picoctf.org", desc:"Free beginner-friendly CTF built by Carnegie Mellon."}
];

/* ============================================================
   STATE
   ============================================================ */
var CAT_COLORS = {network:"var(--c-network)", web:"var(--c-web)", crypto:"var(--c-crypto)", forensics:"var(--c-forensics)", malware:"var(--c-malware)", ad:"var(--c-ad)", cloud:"var(--c-cloud)", osint:"var(--c-osint)"};
DATA.forEach(function(c){ c.dot = CAT_COLORS[c.id] || "var(--accent)"; });
var favorites = loadFavorites();
var activeFilter = "all"; // category id or "all" or "fav"

function loadFavorites(){
  try{
    var raw = localStorage.getItem("cybercmds_favorites");
    return raw ? JSON.parse(raw) : [];
  }catch(e){ return []; }
}
function saveFavorites(){
  try{ localStorage.setItem("cybercmds_favorites", JSON.stringify(favorites)); }catch(e){}
}
function favKey(catId, name){ return catId + "::" + name; }

/* ============================================================
   RENDER
   ============================================================ */
var categoriesEl = document.getElementById("categories");
var railEl = document.getElementById("rail");
var railMobileEl = document.getElementById("railMobile");
var resourceGridEl = document.getElementById("resourceGrid");
var searchEl = document.getElementById("search");
var resultCountEl = document.getElementById("resultCount");
var emptyStateEl = document.getElementById("emptyState");

function countTotal(){
  var n = 0;
  DATA.forEach(function(c){ n += c.commands.length; });
  return n;
}
var TOTAL = countTotal();

function renderRail(){
  var items = "";
  items += railChip("all", "All commands", null, TOTAL);
  DATA.forEach(function(cat){
    items += railChip(cat.id, cat.label, cat.dot, cat.commands.length);
  });
  railEl.innerHTML = items;

  var favCount = favorites.length;
  if(favCount > 0){
    railEl.innerHTML += '<div class="rail-fav">' + railChip("fav", "★ Favorites", "var(--accent)", favCount) + '</div>';
  }

  railMobileEl.innerHTML = Array.prototype.slice.call(railEl.querySelectorAll(".rail-item")).map(function(btn){
    return '<button class="chip" data-filter="' + btn.getAttribute("data-filter") + '">' + btn.textContent.replace(/\s+/g," ").trim() + '</button>';
  }).join("");

  bindRailEvents();
}

function railChip(id, label, dot, count){
  var dotHtml = dot ? '<span class="rail-dot" style="background:' + dot + '"></span>' : '';
  return '<button class="rail-item" data-filter="' + id + '">' + dotHtml +
    '<span>' + label + '</span><span class="count">' + count + '</span></button>';
}

function bindRailEvents(){
  var all = railEl.querySelectorAll(".rail-item").length ?
    railEl.querySelectorAll("[data-filter]") : [];
  var allBtns = railEl.querySelectorAll("[data-filter]");
  var mobileBtns = railMobileEl.querySelectorAll("[data-filter]");
  function onClick(e){
    var f = e.currentTarget.getAttribute("data-filter");
    activeFilter = f;
    searchEl.value = "";
    applyFilters();
  }
  Array.prototype.forEach.call(allBtns, function(b){ b.addEventListener("click", onClick); });
  Array.prototype.forEach.call(mobileBtns, function(b){ b.addEventListener("click", onClick); });
}

function cardHtml(cat, cmd){
  var starred = favorites.indexOf(favKey(cat.id, cmd.name)) > -1;
  var html = '<article class="card" style="--cat:' + cat.dot + '" data-cat="' + cat.id + '" data-search="' +
    (cmd.name + " " + cmd.desc + " " + cmd.usage).toLowerCase().replace(/"/g,'&quot;') + '">';
  html += '<div class="card-top"><div class="card-name">' + escapeHtml(cmd.name) + '</div>';
  html += '<div class="card-actions">';
  html += '<button class="icon-btn copy-btn" title="Copy usage" aria-label="Copy usage">⧉</button>';
  html += '<button class="icon-btn fav-btn' + (starred ? ' starred' : '') + '" title="Toggle favorite" aria-label="Toggle favorite" data-key="' + favKey(cat.id, cmd.name) + '">' + (starred ? '★' : '☆') + '</button>';
  html += '</div></div>';
  if(cmd.modern){ html += '<span class="modern-pill">▲ current best practice</span>'; }
  html += '<div class="card-desc">' + escapeHtml(cmd.desc) + '</div>';
  html += '<div class="card-usage" data-copy="' + escapeHtml(cmd.usage + (cmd.example ? "\n" + cmd.example : "")) + '">' + escapeHtml(cmd.usage) + '</div>';
  if(cmd.example){ html += '<div class="card-example">$ ' + escapeHtml(cmd.example) + '</div>'; }
  if(cmd.legacy){
    html += '<div class="legacy-note"><span>⚠</span><span><b>Outdated:</b> ' + escapeHtml(cmd.legacy.note) + ' <b>Use instead:</b> ' + escapeHtml(cmd.legacy.replacement) + '</span></div>';
  }
  html += '</article>';
  return html;
}

function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, function(c){
    return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
  });
}

function renderCategories(){
  var html = "";
  DATA.forEach(function(cat){
    html += '<section class="category-section" style="--cat:' + cat.dot + '" id="cat-' + cat.id + '" data-cat="' + cat.id + '">';
    html += '<div class="cat-head"><h2>' + escapeHtml(cat.label) + '</h2><span class="cat-count">' + cat.commands.length + '</span><span class="cat-desc">' + escapeHtml(cat.desc) + '</span></div>';
    html += '<div class="grid">';
    cat.commands.forEach(function(cmd){ html += cardHtml(cat, cmd); });
    html += '</div></section>';
  });
  categoriesEl.innerHTML = html;
  bindCardEvents();
}

function bindCardEvents(){
  Array.prototype.forEach.call(categoriesEl.querySelectorAll(".copy-btn"), function(btn){
    btn.addEventListener("click", function(){
      var text = btn.closest(".card").querySelector(".card-usage").getAttribute("data-copy");
      copyText(text);
    });
  });
  Array.prototype.forEach.call(categoriesEl.querySelectorAll(".fav-btn"), function(btn){
    btn.addEventListener("click", function(){
      var key = btn.getAttribute("data-key");
      var idx = favorites.indexOf(key);
      if(idx > -1){ favorites.splice(idx,1); btn.classList.remove("starred"); btn.textContent = "☆"; }
      else{ favorites.push(key); btn.classList.add("starred"); btn.textContent = "★"; }
      saveFavorites();
      renderRail();
      if(activeFilter === "fav"){ applyFilters(); }
    });
  });
}

function copyText(text){
  function done(){ showToast("Copied to clipboard"); }
  function fail(){ showToast("Select the text to copy — clipboard blocked here"); }
  try{
    navigator.clipboard.writeText(text).then(done, fail);
  }catch(e){ fail(); }
}

var toastTimer;
function showToast(msg){
  var el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function(){ el.classList.remove("show"); }, 1800);
}

function renderResources(){
  resourceGridEl.innerHTML = RESOURCES.map(function(r){
    return '<a class="res-card" href="' + r.url + '" target="_blank" rel="noopener">' +
      '<div class="name">' + escapeHtml(r.name) + '</div>' +
      '<div class="desc">' + escapeHtml(r.desc) + '</div></a>';
  }).join("");
}

/* ============================================================
   FILTERING
   ============================================================ */
function applyFilters(){
  var query = searchEl.value.trim().toLowerCase();
  var cards = categoriesEl.querySelectorAll(".card");
  var sections = categoriesEl.querySelectorAll(".category-section");
  var visibleCount = 0;

  Array.prototype.forEach.call(cards, function(card){
    var cat = card.getAttribute("data-cat");
    var matchesCategory =
      activeFilter === "all" ||
      (activeFilter === "fav" && favorites.indexOf(cat + "::" + card.querySelector(".card-name").textContent) > -1) ||
      activeFilter === cat;
    var matchesQuery = !query || card.getAttribute("data-search").indexOf(query) > -1;
    var show = matchesCategory && matchesQuery;
    card.classList.toggle("hidden", !show);
    if(show) visibleCount++;
  });

  Array.prototype.forEach.call(sections, function(sec){
    var anyVisible = sec.querySelectorAll(".card:not(.hidden)").length > 0;
    sec.classList.toggle("hidden", !anyVisible);
  });

  emptyStateEl.classList.toggle("hidden", visibleCount !== 0);

  if(query){
    resultCountEl.textContent = visibleCount + " of " + TOTAL + " commands match “" + searchEl.value.trim() + "”";
  } else if(activeFilter === "fav"){
    resultCountEl.innerHTML = "<b>" + visibleCount + "</b> favorited command" + (visibleCount===1?"":"s");
  } else if(activeFilter !== "all"){
    resultCountEl.innerHTML = "<b>" + visibleCount + "</b> commands in this category";
  } else {
    resultCountEl.innerHTML = "<b>" + TOTAL + "</b> commands across " + DATA.length + " categories";
  }

  // sync active state on rail/chips
  Array.prototype.forEach.call(document.querySelectorAll("[data-filter]"), function(btn){
    var isActive = btn.getAttribute("data-filter") === activeFilter;
    btn.classList.toggle("active", isActive && !query);
  });
}

/* ============================================================
   CLOCK + THEME
   ============================================================ */
function tickClock(){
  var d = new Date();
  var el = document.getElementById("clock");
  el.textContent = d.toLocaleTimeString([], {hour:"2-digit", minute:"2-digit", second:"2-digit"});
}

function initTheme(){
  var saved;
  try{ saved = localStorage.getItem("cybercmds_theme"); }catch(e){ saved = null; }
  if(saved === "dark" || saved === "light"){
    document.documentElement.setAttribute("data-theme", saved);
  }
  document.getElementById("themeBtn").addEventListener("click", function(){
    var current = document.documentElement.getAttribute("data-theme");
    var prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    var effectiveDark = current ? current === "dark" : prefersDark;
    var next = effectiveDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try{ localStorage.setItem("cybercmds_theme", next); }catch(e){}
  });
}

/* ============================================================
   INIT
   ============================================================ */
function init(){
  renderRail();
  renderCategories();
  renderResources();
  var nModern = 0, nLegacy = 0;
  DATA.forEach(function(c){ c.commands.forEach(function(k){ if(k.modern) nModern++; if(k.legacy) nLegacy++; }); });
  document.getElementById("statCmds").textContent = TOTAL;
  document.getElementById("statCats").textContent = DATA.length;
  document.getElementById("statModern").textContent = nModern;
  document.getElementById("statLegacy").textContent = nLegacy;
  applyFilters();
  tickClock();
  setInterval(tickClock, 1000);
  initTheme();

  searchEl.addEventListener("input", function(){
    if(searchEl.value.trim()){ activeFilter = "all"; }
    applyFilters();
  });
  document.getElementById("clearBtn").addEventListener("click", function(){
    searchEl.value = "";
    activeFilter = "all";
    applyFilters();
  });
  document.addEventListener("keydown", function(e){
    var tag = (e.target && e.target.tagName) || "";
    if(e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA"){
      e.preventDefault();
      searchEl.focus();
    } else if(e.key === "Escape" && document.activeElement === searchEl){
      searchEl.value = "";
      applyFilters();
      searchEl.blur();
    }
  });
}

if(document.readyState === "loading"){
  document.addEventListener("DOMContentLoaded", init);
}else{
  init();
}

var hot = window.claude && window.claude.hot;
if(hot){
  if(hot.ready){ hot.ready(function(){}); }
}
})();
