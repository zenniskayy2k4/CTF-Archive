#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "ap_provider.h"
#include "apr_strings.h"

#include "mod_auth.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netdb.h>

#define SSO_PORT 3000
#define BUFFER_SIZE 2048
#define SSO_PATH "/sso/text"
#define SSO_HOST "express_sso"
#define HTTP_HEADER_END "\r\n\r\n"

APLOG_USE_MODULE(auth_thcity);


unsigned int get_http_status_code(const char *response) {
    unsigned int status_code;
    if (sscanf(response, "HTTP/%*d.%*d %u", &status_code) == 1)
        return status_code;
    return HTTP_INTERNAL_SERVER_ERROR; // Assume server error
}

static authn_status thcity_sso_check_password(request_rec *r,
                                           const char *username,
                                           const char *password)
{
    int sock;
    struct hostent *he;
    struct sockaddr_in server_addr;
    char *request  = apr_palloc(r->pool, BUFFER_SIZE);
    char *response = apr_palloc(r->pool, BUFFER_SIZE);

    if(!username || !password) return AUTH_GENERAL_ERROR;

    he = gethostbyname(SSO_HOST);
    if (!he) return AUTH_GENERAL_ERROR;

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return AUTH_GENERAL_ERROR;
    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Connected to host: " SSO_HOST);

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Socket opened");
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SSO_PORT);
    server_addr.sin_addr = *((struct in_addr *)he->h_addr);

    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(struct sockaddr)) < 0) {
        close(sock);
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "Connection failed");
        return AUTH_GENERAL_ERROR;
    }

    int copied = snprintf(request, BUFFER_SIZE,
        "GET %s?username=%s&password=%s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: mod_auth_thcity/1.0\r\n"
        "Connection: close\r\n"
        "\r\n",
        SSO_PATH, username, password, SSO_HOST
    );

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Request: %s", request);
    if(copied < 0 || copied >= BUFFER_SIZE){
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "Request too big [%d] bytes", copied);
        return AUTH_USER_NOT_FOUND;
    }

    if (send(sock, request, strlen(request), 0) < 0) {
        close(sock);
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "Failed sending request");
        return AUTH_GENERAL_ERROR;
    }

    ssize_t total = 0, n;
    while (total < (ssize_t)(BUFFER_SIZE)) {
        n = recv(sock, response + total, BUFFER_SIZE - 1 - total, 0);
        if (n < 0) { close(sock); return AUTH_GENERAL_ERROR; }
        if (n == 0) break; // connection closed by server
        total += n;
    }
    response[total] = '\0';
    close(sock);

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Response %ld bytes HTTP [%u]", strlen(response), get_http_status_code(response));
    // Is response code OK or CREATED ?
    if (get_http_status_code(response) > 201) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "Auth failed for %s", username);
        return AUTH_USER_NOT_FOUND;
    }

    // Skip the headers and get the response
    char *body = strstr(response, "\r\n\r\n");
    if(!body) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "No response body found");
        return AUTH_USER_NOT_FOUND;
    }

    // Start parsing the body and look for success or failure
    body += (sizeof(HTTP_HEADER_END) - 1);
    const char *ptr_response = body;
    char *line;
    while (1) {
        line = ap_getword(r->pool, &ptr_response, '\n');
        if(!line || *line == '\0') {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "No response found inside server answer");
            return AUTH_USER_NOT_FOUND;
        }
        if (strstr(line, "AuthNOK") != NULL){
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "AuthNOK --> Access denied");
            return AUTH_USER_NOT_FOUND;
        }
        if (strstr(line, "AuthOK") != NULL) break;
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Auth seems OK, looking for username");
    // Now look for the "username" and extract the answer between
    // ".*"
    while (1) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Looking for username in line: %s", line);
        if (strstr(line, "\"username\"") != NULL){
            break;
        }
        line = ap_getword(r->pool, &ptr_response, '\n');
        if(!line || *line == '\0') return AUTH_USER_NOT_FOUND;
    }

    int indice = strstr(line, "\"username\"") - line;
    line += indice + sizeof("\"username\"") - 1;

    char *key_start = strchr(line, '"');
    if (!key_start) return AUTH_USER_NOT_FOUND;
    key_start ++;

    char *key_end = strchr(key_start + 1, '"');
    if (!key_end) return AUTH_USER_NOT_FOUND;
    *key_end = '\0';

    r->user = apr_pstrndup(r->pool, key_start, key_end - key_start);
    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "Authentication succeeded as %s", r->user);
    return AUTH_GRANTED;
}

static const authn_provider authn_thcity_provider =
{
    &thcity_sso_check_password,
    NULL,
};

static int sst_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                            apr_pool_t *ptemp, server_rec *s)
{
    ap_add_version_component(pconf, "mod_auth_thcity/1.0");
    return OK;
}

static void thcity_register_hooks(apr_pool_t *p)
{
    ap_register_auth_provider(p, AUTHN_PROVIDER_GROUP, "thcity-sso",
                              AUTHN_PROVIDER_VERSION,
                              &authn_thcity_provider, AP_AUTH_INTERNAL_PER_CONF);
    ap_hook_post_config(sst_post_config, NULL, NULL, APR_HOOK_MIDDLE);
}

module AP_MODULE_DECLARE_DATA auth_thcity_module = {
    STANDARD20_MODULE_STUFF,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    thcity_register_hooks
};
