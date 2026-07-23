// script.js - StealthByte Client Application Engine

document.addEventListener("DOMContentLoaded", () => {

    // --- 1. SIGN UP FORM ---
    const signupForm = document.getElementById("signupForm");
    if (signupForm) {
        signupForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const formData = new FormData(signupForm);
            const data = Object.fromEntries(formData.entries());

            if (data.password !== data.confirm_password) {
                alert("Passwords do not match!");
                return;
            }

            const res = await fetch("/api/signup", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(data)
            });

            const result = await res.json();
            alert(result.message);
            if (result.status === "success") {
                window.location.href = "login.html";
            }
        });
    }

    // --- 2. LOGIN FORM ---
    const loginForm = document.getElementById("loginForm");
    if (loginForm) {
        loginForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const formData = new FormData(loginForm);
            const data = Object.fromEntries(formData.entries());

            const res = await fetch("/api/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(data)
            });

            const result = await res.json();
            if (result.status === "success") {
                window.location.href = "Homepage.html";
            } else {
                alert(result.message);
            }
        });
    }

    // --- 3. FORGOT PASSWORD FORM ---
    const forgotForm = document.getElementById("forgotForm");
    if (forgotForm) {
        forgotForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const email = document.getElementById("resetEmail").value.trim();
            const new_password = document.getElementById("resetNewPassword").value;

            const res = await fetch("/api/forgot-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email, new_password })
            });

            const result = await res.json();
            alert(result.message);
            if (result.status === "success") {
                window.location.href = "login.html";
            }
        });
    }

    // --- 4. DEPOSIT FORM HANDLER ---
    const depositForm = document.getElementById("depositForm");
    if (depositForm) {
        depositForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const amount = document.getElementById("depositAmount").value;

            const res = await fetch("/api/deposit", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ amount: parseFloat(amount) })
            });

            const result = await res.json();
            alert(result.message);

            if (result.status === "success") {
                closeModal("depositModal");
                depositForm.reset();
                loadDashboard();
            }
        });
    }

    // --- 5. WITHDRAW FORM HANDLER ---
    const withdrawForm = document.getElementById("withdrawForm");
    if (withdrawForm) {
        withdrawForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const amount = document.getElementById("withdrawAmount").value;

            const res = await fetch("/api/withdraw", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ amount: parseFloat(amount) })
            });

            const result = await res.json();
            alert(result.message);

            if (result.status === "success") {
                closeModal("withdrawModal");
                withdrawForm.reset();
                loadDashboard();
            }
        });
    }

    // --- 6. TRANSFER FORM HANDLER ---
    const transferForm = document.getElementById("transferForm");
    if (transferForm) {
        transferForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const target_account = document.getElementById("transferTarget").value;
            const amount = document.getElementById("transferAmount").value;

            const res = await fetch("/api/transfer", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ 
                    target_account: parseInt(target_account, 10), 
                    amount: parseFloat(amount) 
                })
            });

            const result = await res.json();
            alert(result.message);

            if (result.status === "success") {
                closeModal("transferModal");
                transferForm.reset();
                loadDashboard();
            }
        });
    }

    // --- 7. SECURITY / CHANGE PASSWORD HANDLER ---
    const passwordForm = document.getElementById("passwordForm");
    if (passwordForm) {
        passwordForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const old_password = document.getElementById("oldPassword").value;
            const new_password = document.getElementById("newPassword").value;

            const res = await fetch("/api/change-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ old_password, new_password })
            });

            const result = await res.json();
            alert(result.message);

            if (result.status === "success") {
                closeModal("passwordModal");
                passwordForm.reset();
            }
        });
    }

    // --- 8. LOGOUT HANDLER ---
    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) {
        logoutBtn.addEventListener("click", async (e) => {
            e.preventDefault();
            await fetch("/api/logout", { method: "POST" });
            window.location.href = "login.html";
        });
    }

    // --- 9. DASHBOARD INITIAL LOAD ---
    const balanceDisplay = document.getElementById("balanceDisplay");
    if (balanceDisplay) {
        loadDashboard();
    }
});

// Load user dashboard stats from index.py
async function loadDashboard() {
    const res = await fetch("/api/dashboard");
    if (res.status === 401) {
        window.location.href = "login.html";
        return;
    }

    const data = await res.json();
    if (data.status === "success") {
        document.getElementById("userGreeting").textContent = `Welcome Back, ${data.full_name}`;
        document.getElementById("accNumDisplay").textContent = `#${data.account_number}`;
        document.getElementById("balanceDisplay").textContent = `$${data.balance.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;

        const tbody = document.getElementById("txHistoryBody");
        tbody.innerHTML = "";

        if (!data.history || data.history.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: #a0aec0;">No transactions carried out yet.</td></tr>`;
        } else {
            data.history.forEach(tx => {
                const isPositive = tx.type === 'DEPOSIT' || tx.type === 'TRANSFER_IN';
                const sign = isPositive ? '+' : '-';
                const cssClass = isPositive ? 'positive' : 'negative';

                tbody.innerHTML += `
                    <tr>
                        <td class="tx-type">${tx.type}</td>
                        <td class="tx-amount ${cssClass}">${sign}$${tx.amount.toFixed(2)}</td>
                        <td>${tx.counterparty}</td>
                        <td>${tx.date}</td>
                    </tr>
                `;
            });
        }
    }
}