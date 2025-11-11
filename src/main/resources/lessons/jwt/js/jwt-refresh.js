$(document).ready(function () {
    login('Jerry');
})

function getSecretPassword() {
    // Retrieve the password from a runtime-injected secure source.
    // Priority: meta tag -> global config object -> localStorage.
    // Do NOT fall back to a hard-coded secret. If no secret is available, fail safely.
    var meta = document.querySelector('meta[name="jwt-password"]');
    if (meta && meta.content) {
        return meta.content;
    }
    if (window.__CONFIG__ && window.__CONFIG__.JWT_PASSWORD) {
        return window.__CONFIG__.JWT_PASSWORD;
    }
    // As a last resort for local/test environments, an operator may provide a password in localStorage.
    var lsPass = localStorage.getItem('jwt_password');
    if (lsPass) {
        return lsPass;
    }

    // No secret available: log a non-sensitive error and abort operations that require the secret.
    console.error('JWT login password not provided. Aborting login to prevent accidental secret exposure.');
    return null;
}

function login(user) {
    var password = getSecretPassword();
    if (!password) {
        // Fail safely: do not attempt login without a password and do not expose any secret in logs.
        return;
    }

    $.ajax({
        type: 'POST',
        url: 'JWT/refresh/login',
        contentType: "application/json",
        data: JSON.stringify({user: user, password: password})
    }).done(
        function (response) {
            // Store tokens returned by the backend. Do not log token values.
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
        }
    ).fail(function (jqXHR, textStatus, errorThrown) {
        console.error('Login request failed: ' + textStatus);
    });
}

//Dev comment: Pass token as header as we had an issue with tokens ending up in the access_log
webgoat.customjs.addBearerToken = function () {
    var headers_to_set = {};
    headers_to_set['Authorization'] = 'Bearer ' + localStorage.getItem('access_token');
    return headers_to_set;
}

//Dev comment: Temporarily disabled from page we need to work out the refresh token flow but for now we can go live with the checkout page
function newToken() {
    localStorage.getItem('refreshToken');
    $.ajax({
        headers: {
            'Authorization': 'Bearer ' + localStorage.getItem('access_token')
        },
        type: 'POST',
        url: 'JWT/refresh/newToken',
        data: JSON.stringify({refreshToken: localStorage.getItem('refresh_token')})
    }).done(
        function (response) {
            // Expect backend to return new tokens in response. Save them without logging values.
            if (response && response.access_token) {
                localStorage.setItem('access_token', response.access_token);
            }
            if (response && response.refresh_token) {
                localStorage.setItem('refresh_token', response.refresh_token);
            }
        }
    ).fail(function (jqXHR, textStatus) {
        console.error('Token refresh failed: ' + textStatus);
    });
}
