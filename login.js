
const loginForm = document.getElementById("loginForm");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const loginButton = document.getElementById("loginButton");
const loginMessage = document.getElementById("loginMessage");
const togglePassword = document.getElementById("togglePassword");

// Change Password elements
const changePasswordPanel = document.getElementById("changePasswordPanel");
const changePasswordForm = document.getElementById("changePasswordForm");
const changePasswordButton = document.getElementById("changePasswordButton");
const changePasswordMessage = document.getElementById("changePasswordMessage");

// Show or hide login password
togglePassword.addEventListener("click", () => {
    const showing = passwordInput.type === "text";

    passwordInput.type = showing ? "password" : "text";
    togglePassword.textContent = showing ? "Show" : "Hide";
});

// Display login message
function showMessage(message, type) {
    loginMessage.textContent = message;
    loginMessage.className = "login-message " + type;
}

// Display password panel message
function showPanelMessage(element, message, type) {
    element.textContent = message;
    element.className = "panel-message " + type;
}

// Clear password panel message
function clearPanelMessage(element) {
    element.textContent = "";
    element.className = "panel-message";
}

// Open Change Password
document.getElementById("openChangePassword").addEventListener("click", () => {
    changePasswordPanel.classList.add("active");

    document.getElementById("changeUsername").value =
        usernameInput.value.trim();

    clearPanelMessage(changePasswordMessage);
});

// Close Change Password
document.getElementById("closeChangePassword").addEventListener("click", () => {
    changePasswordPanel.classList.remove("active");
});

// Safely read server JSON response
async function readResponse(response) {
    const text = await response.text();

    try {
        return JSON.parse(text);
    } catch {
        throw new Error(
            "Server returned an invalid response. Check the server and try again."
        );
    }
}

// ================= LOGIN =================

loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const username = usernameInput.value.trim();
    const password = passwordInput.value;

    if (!username || !password) {
        showMessage("Please enter your username and password.", "error");
        return;
    }

    loginButton.disabled = true;
    loginButton.innerHTML = "<span>Signing in...</span>";

    try {
        const response = await fetch("/api/login", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                username,
                password
            })
        });

        const result = await readResponse(response);

        if (!response.ok || !result.success) {
            throw new Error(result.message || "Login failed.");
        }

        showMessage("Login successful! Redirecting...", "success");

        window.location.href = "/dashboard";

    } catch (error) {
        showMessage(error.message || "Unable to connect to server.", "error");

        loginButton.disabled = false;
        loginButton.innerHTML =
            "<span>Sign In to Dashboard</span><span>→</span>";
    }
});

// ================= CHANGE PASSWORD =================

changePasswordForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const username =
        document.getElementById("changeUsername").value.trim();

    const currentPassword =
        document.getElementById("currentPassword").value;

    const newPassword =
        document.getElementById("changeNewPassword").value;

    const confirmPassword =
        document.getElementById("changeConfirmPassword").value;

    if (newPassword.length < 8) {
        showPanelMessage(
            changePasswordMessage,
            "New password must contain at least 8 characters.",
            "error"
        );
        return;
    }

    if (newPassword !== confirmPassword) {
        showPanelMessage(
            changePasswordMessage,
            "New password and confirmation do not match.",
            "error"
        );
        return;
    }

    changePasswordButton.disabled = true;
    changePasswordButton.textContent = "Updating...";

    try {
        const response = await fetch("/api/change-password", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                username,
                currentPassword,
                newPassword
            })
        });

        const result = await readResponse(response);

        if (!response.ok || !result.success) {
            throw new Error(result.message || "Password change failed.");
        }

        showPanelMessage(
            changePasswordMessage,
            result.message || "Password changed successfully!",
            "success"
        );

        changePasswordForm.reset();
        usernameInput.value = username;

        setTimeout(() => {
            changePasswordPanel.classList.remove("active");
            passwordInput.value = "";
            passwordInput.focus();

            showMessage(
                "Password changed. Please log in with your new password.",
                "success"
            );
        }, 1800);

    } catch (error) {
        showPanelMessage(
            changePasswordMessage,
            error.message,
            "error"
        );

    } finally {
        changePasswordButton.disabled = false;
        changePasswordButton.textContent = "Update Password";
    }
});

// ================= REDIRECT ALREADY LOGGED-IN TEACHER =================

fetch("/api/me")
    .then(response => {
        if (response.ok) {
            window.location.replace("/dashboard");
        }
    })
    .catch(() => {});
