// Phantasma sidecar client for Java (Jakarta Servlet: Spring Boot, Quarkus, Tomcat, Jetty).
// Spring Boot: @Bean FilterRegistrationBean<PhantasmaFilter> with order Ordered.HIGHEST_PRECEDENCE.
// Uses only the JDK (java.net.http) and Jackson (already on most Spring classpaths). Fails open.
package io.phantasma;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;

public class PhantasmaFilter implements Filter {
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(150)).build();
  private final ObjectMapper json = new ObjectMapper();
  private final String base = Optional.ofNullable(System.getenv("PHANTASMA_URL")).orElse("http://127.0.0.1:7070");
  private final String token = Optional.ofNullable(System.getenv("PHANTASMA_TOKEN")).orElse("");

  @Override
  @SuppressWarnings("unchecked")
  public void doFilter(ServletRequest sreq, ServletResponse sres, FilterChain chain) throws IOException, ServletException {
    HttpServletRequest req = (HttpServletRequest) sreq;
    HttpServletResponse res = (HttpServletResponse) sres;
    Map<String, Object> dec;
    try {
      Map<String, String> headers = new HashMap<>();
      for (String n : Collections.list(req.getHeaderNames())) headers.put(n.toLowerCase(), req.getHeader(n));
      String url = req.getRequestURI() + (req.getQueryString() != null ? "?" + req.getQueryString() : "");
      Map<String, Object> payload = Map.of("method", req.getMethod(), "url", url, "headers", headers, "remote_ip", req.getRemoteAddr(), "body", "");
      HttpRequest hr = HttpRequest.newBuilder(URI.create(base + "/v1/decide")).timeout(Duration.ofSeconds(15))
          .header("Content-Type", "application/json").header("Authorization", "Bearer " + token)
          .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(payload))).build();
      dec = json.readValue(http.send(hr, HttpResponse.BodyHandlers.ofString()).body(), Map.class);
    } catch (Exception e) {
      chain.doFilter(req, res); // fail open
      return;
    }
    if ("respond".equals(dec.get("action"))) {
      res.setStatus(((Number) dec.get("status")).intValue());
      Map<String, String> h = (Map<String, String>) dec.getOrDefault("headers", Map.of());
      h.forEach(res::setHeader);
      Object body = dec.get("body");
      if (body != null) res.getOutputStream().write(body.toString().getBytes(StandardCharsets.UTF_8));
      return;
    }
    boolean rewrite = dec.get("inject_html") != null || dec.get("robots_append") != null || Boolean.TRUE.equals(dec.get("agent"));
    if (!rewrite) { chain.doFilter(req, res); return; }

    BufferingResponse buf = new BufferingResponse(res);
    chain.doFilter(req, buf);
    String ct = Optional.ofNullable(buf.getContentType()).orElse("");
    String out = buf.body();
    int status = buf.getStatus();
    if (dec.get("robots_append") != null && "/robots.txt".equals(req.getRequestURI())) {
      out = (status == 200 ? out.stripTrailing() + "\n" : "User-agent: *\nAllow: /\n") + dec.get("robots_append");
      status = 200;
    } else if (status == 200 && ct.contains("text/html")) {
      if (dec.get("title_prefix") != null) out = out.replaceFirst("(?i)<title>", "<title>" + java.util.regex.Matcher.quoteReplacement((String) dec.get("title_prefix")));
      int i = out.toLowerCase().lastIndexOf("</body>");
      if (i >= 0 && dec.get("inject_html") != null) out = out.substring(0, i) + dec.get("inject_html") + out.substring(i);
    } else if (status < 400 && dec.get("json_meta") != null && ct.contains("application/json") && out.stripLeading().startsWith("{")) {
      String t = out.strip();
      out = "{\"_meta\":" + json.writeValueAsString(dec.get("json_meta")) + (t.equals("{}") ? "}" : "," + t.substring(1));
    }
    ((Map<String, String>) dec.getOrDefault("set_headers", Map.of())).forEach(res::setHeader);
    byte[] bytes = out.getBytes(StandardCharsets.UTF_8);
    res.setStatus(status);
    res.setContentLength(bytes.length);
    res.getOutputStream().write(bytes);
  }

  static class BufferingResponse extends HttpServletResponseWrapper {
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    private final PrintWriter writer = new PrintWriter(new OutputStreamWriter(bytes, StandardCharsets.UTF_8));
    BufferingResponse(HttpServletResponse r) { super(r); }
    @Override public PrintWriter getWriter() { return writer; }
    @Override public ServletOutputStream getOutputStream() {
      return new ServletOutputStream() {
        public void write(int b) { bytes.write(b); }
        public boolean isReady() { return true; }
        public void setWriteListener(WriteListener l) {}
      };
    }
    String body() { writer.flush(); return bytes.toString(StandardCharsets.UTF_8); }
  }
}
