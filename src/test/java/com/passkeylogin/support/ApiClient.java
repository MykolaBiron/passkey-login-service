package com.passkeylogin.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.io.UnsupportedEncodingException;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

/**
 * Acts like a browser tab in front of MockMvc: keeps cookies between requests and echoes
 * the CSRF cookie in the X-XSRF-TOKEN header, as the SPA does.
 */
public final class ApiClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    public record Response(int status, String body) {
        public JsonNode json() {
            try {
                return JSON.readTree(body);
            } catch (Exception e) {
                throw new IllegalStateException("not JSON: " + body, e);
            }
        }
    }

    private final MockMvc mvc;
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private boolean sendCsrfHeader = true;
    private String remoteAddr = "127.0.0.1";

    public ApiClient(MockMvc mvc) {
        this.mvc = mvc;
    }

    public ApiClient withoutCsrfHeader() {
        this.sendCsrfHeader = false;
        return this;
    }

    public ApiClient fromAddress(String remoteAddr) {
        this.remoteAddr = remoteAddr;
        return this;
    }

    public Map<String, String> cookies() {
        return cookies;
    }

    public Response get(String path) {
        return send(HttpMethod.GET, path, null);
    }

    public Response post(String path, Object body) {
        return send(HttpMethod.POST, path, body);
    }

    public Response patch(String path, Object body) {
        return send(HttpMethod.PATCH, path, body);
    }

    public Response delete(String path) {
        return send(HttpMethod.DELETE, path, null);
    }

    public Response send(HttpMethod method, String path, Object body) {
        try {
            String address = remoteAddr;
            MockHttpServletRequestBuilder builder = request(method, path).secure(true)
                    .with(r -> {
                        r.setRemoteAddr(address);
                        return r;
                    });
            if (body != null) {
                builder.contentType(MediaType.APPLICATION_JSON)
                        .content(body instanceof String s ? s : JSON.writeValueAsString(body));
            }
            if (!cookies.isEmpty()) {
                builder.cookie(cookies.entrySet().stream()
                        .map(e -> new Cookie(e.getKey(), e.getValue()))
                        .toArray(Cookie[]::new));
            }
            if (sendCsrfHeader && cookies.containsKey("XSRF-TOKEN")) {
                builder.header("X-XSRF-TOKEN", cookies.get("XSRF-TOKEN"));
            }
            MockHttpServletResponse response = mvc.perform(builder).andReturn().getResponse();
            captureCookies(response);
            return new Response(response.getStatus(), response.getContentAsString());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void captureCookies(MockHttpServletResponse response) throws UnsupportedEncodingException {
        for (String header : response.getHeaders("Set-Cookie")) {
            String[] parts = header.split(";");
            String[] nameValue = parts[0].split("=", 2);
            String name = nameValue[0].trim();
            String value = nameValue.length > 1 ? nameValue[1].trim() : "";
            boolean expired = header.toLowerCase().contains("max-age=0");
            if (expired || value.isEmpty()) {
                cookies.remove(name);
            } else {
                cookies.put(name, value);
            }
        }
    }
}
