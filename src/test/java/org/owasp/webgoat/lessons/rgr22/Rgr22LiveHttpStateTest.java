/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.rgr22;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionIdListener;
import jakarta.servlet.http.HttpSessionListener;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.session.LessonSession;
import org.owasp.webgoat.lessons.idor.UserProfile;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * Real TCP requests with Spring Security, real session state, and the actor's actual HSQLDB schema.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    },
    properties = {
      "server.address=127.0.0.1",
      "spring.datasource.url=jdbc:hsqldb:mem:rgr22LiveHttp"
    })
@Import(Rgr22LiveHttpStateTest.ObservationConfiguration.class)
class Rgr22LiveHttpStateTest {
  @TempDir static Path directory;
  @LocalServerPort int port;
  @Autowired SessionObservation sessions;

  @Autowired
  @Qualifier("dataSource")
  DataSource dataSource;

  // Only the unrelated external OAuth client is replaced; controllers, security, sessions and DB
  // are real.
  @MockitoBean ClientRegistrationRepository clientRegistrationRepository;

  @DynamicPropertySource
  static void directories(DynamicPropertyRegistry registry) {
    registry.add("webgoat.user.directory", () -> directory.toString());
  }

  @Test
  void rejectedPutPreservesTheSameHttpSession() throws Exception {
    Actor actor = register();
    assertEquals(
        200, actor.send("POST", "/IDOR/login", "username=tom&password=cat", false).statusCode());
    HttpSession httpSession = actor.session();
    LessonSession lesson = (LessonSession) httpSession.getAttribute("scopedTarget.userSessionData");
    assertNotNull(lesson, "Observe the actual lesson bean in the authenticated HTTP session");
    assertEquals("2342384", lesson.getValue("idor-authenticated-user-id"));

    // Distinct pre-existing values make an accidental write/replacement observable.
    UserProfile own = new UserProfile("2342384");
    own.setColor("green");
    UserProfile other = new UserProfile("2342388");
    lesson.setValue("idor-updated-own-profile", own);
    lesson.setValue("idor-updated-other-profile", other);
    Map<?, ?> ownBefore = new HashMap<>(own.profileToMap());
    Map<?, ?> otherBefore = new HashMap<>(other.profileToMap());
    assertTrue(
        actor.send("GET", "/IDOR/profile/2342384", null, false).body().contains("color=green"));

    HttpResponse<String> rejected =
        actor.send(
            "PUT",
            "/IDOR/profile/2342388",
            "{\"userId\":\"2342388\",\"color\":\"red\",\"role\":1}",
            true);
    assertEquals(403, rejected.statusCode());
    assertSame(httpSession, actor.session(), "Do not inspect a different/new session");
    assertSame(lesson, actor.session().getAttribute("scopedTarget.userSessionData"));
    assertSame(own, lesson.getValue("idor-updated-own-profile"));
    assertSame(other, lesson.getValue("idor-updated-other-profile"));
    assertEquals(ownBefore, own.profileToMap());
    assertEquals(otherBefore, other.profileToMap());
    assertEquals("tom", lesson.getValue("idor-authenticated-as"));
    assertEquals("2342384", lesson.getValue("idor-authenticated-user-id"));
    HttpResponse<String> readBack = actor.send("GET", "/IDOR/profile/2342384", null, false);
    assertEquals(200, readBack.statusCode());
    assertTrue(readBack.body().contains("color=green"));
    assertEquals(403, actor.send("GET", "/IDOR/profile/2342388", null, false).statusCode());
    System.out.println(
        "LIVE-STATE V-02: HTTP=403; same_session=true; own_profile_unchanged=true;"
            + " other_profile_unchanged=true; own_read_back=200; other_read=403");
  }

  @Test
  void rejectedPostsPreserveTheActorsSchemaAndAdminControlWritesThere() throws Exception {
    Actor actor = register();
    JdbcTemplate jdbc = new JdbcTemplate(dataSource);
    // The name is generated by this test, never taken from an untrusted HTTP parameter.
    String table = "\"" + actor.username + "\".access_control_users";
    jdbc.update(
        "INSERT INTO " + table + " (username,password,admin) VALUES (?,?,?)",
        actor.username,
        "synthetic",
        false);
    List<Map<String, Object>> before =
        jdbc.queryForList("SELECT username,password,admin FROM " + table + " ORDER BY username");
    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM " + table + " WHERE username=? AND admin=false",
            Integer.class,
            actor.username));
    assertEquals(403, actor.send("GET", "/access-control/users", null, true).statusCode());

    for (String route : List.of("/access-control/users", "/access-control/users-admin-fix")) {
      HttpResponse<String> rejected =
          actor.send(
              "POST",
              route,
              "{\"username\":\"rgr22-denied-http\",\"password\":\"synthetic\",\"admin\":true}",
              true);
      assertEquals(403, rejected.statusCode());
      assertEquals(
          0,
          jdbc.queryForObject(
              "SELECT COUNT(*) FROM " + table + " WHERE username=?",
              Integer.class,
              "rgr22-denied-http"));
      assertEquals(
          before,
          jdbc.queryForList("SELECT username,password,admin FROM " + table + " ORDER BY username"));
      assertEquals(
          actor.username,
          ((SecurityContext) actor.session().getAttribute("SPRING_SECURITY_CONTEXT"))
              .getAuthentication()
              .getName());
      System.out.println(
          "LIVE-STATE V-04: route="
              + route
              + "; HTTP=403; actor_schema=true; forbidden_rows=0; full_table_unchanged=true");
    }

    // Mutating lesson data must not grant authority to the HTTP session.
    jdbc.update("UPDATE " + table + " SET admin=true WHERE username=?", actor.username);
    for (String route : List.of("/access-control/users", "/access-control/users-admin-fix")) {
      assertEquals(403, actor.send("GET", route, null, true).statusCode());
      assertEquals(403, actor.send("POST", route,
          "{\"username\":\"rgr22-forged-admin\",\"password\":\"synthetic\",\"admin\":true}", true).statusCode());
    }
    assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE username=?", Integer.class, "rgr22-forged-admin"));
    System.out.println("LIVE-STATE AUTHORITY: lesson_admin=true; server_role=WEBGOAT_USER; both_routes=403; inserted_rows=0");
    // Test-only trusted setup updates the existing server SecurityContext, never a lesson table.
    SecurityContext context = (SecurityContext) actor.session().getAttribute("SPRING_SECURITY_CONTEXT");
    context.setAuthentication(new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
        context.getAuthentication().getPrincipal(), "unused", List.of(
            new org.springframework.security.core.authority.SimpleGrantedAuthority("WEBGOAT_ADMIN"))));
    assertEquals(200, actor.send("GET", "/access-control/users", null, true).statusCode());
    HttpResponse<String> allowed =
        actor.send(
            "POST",
            "/access-control/users",
            "{\"username\":\"rgr22-allowed-http\",\"password\":\"synthetic\",\"admin\":true}",
            true);
    assertEquals(200, allowed.statusCode());
    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM " + table + " WHERE username=?",
            Integer.class,
            "rgr22-allowed-http"));
    assertTrue(
        actor
            .send("GET", "/access-control/users", null, true)
            .body()
            .contains("rgr22-allowed-http"));
    assertEquals(
        0,
        jdbc.queryForObject(
            "SELECT COUNT(*) FROM " + table + " WHERE username=?",
            Integer.class,
            "rgr22-denied-http"));
    System.out.println(
        "LIVE-STATE V-04 control: same_actor_and_schema=true; admin_read=200; admin_write=200;"
            + " allowed_rows=1; forbidden_rows=0");
  }

  private Actor register() throws Exception {
    String username = "rgr22-http-" + UUID.randomUUID().toString().substring(0, 8);
    Actor actor = new Actor(username);
    String password = "Training22";
    String form =
        "username="
            + URLEncoder.encode(username, StandardCharsets.UTF_8)
            + "&password="
            + password
            + "&matchingPassword="
            + password
            + "&agree=agree";
    assertEquals(302, actor.send("POST", "/register.mvc", form, false).statusCode());
    assertEquals(
        302,
        actor
            .send("POST", "/login", "username=" + username + "&password=" + password, false)
            .statusCode());
    assertEquals(200, actor.send("GET", "/mail/count", null, false).statusCode());
    assertEquals(
        username,
        ((SecurityContext) actor.session().getAttribute("SPRING_SECURITY_CONTEXT"))
            .getAuthentication()
            .getName());
    return actor;
  }

  private class Actor {
    final String username;
    final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
    final HttpClient client =
        HttpClient.newBuilder()
            .cookieHandler(cookies)
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    Actor(String username) {
      this.username = username;
    }

    HttpResponse<String> send(String method, String path, String body, boolean json)
        throws Exception {
      HttpRequest.Builder request =
          HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/WebGoat" + path))
              .timeout(Duration.ofSeconds(30));
      if (body != null || json)
        request.header(
            "Content-Type", json ? "application/json" : "application/x-www-form-urlencoded");
      request.method(
          method,
          body == null
              ? HttpRequest.BodyPublishers.noBody()
              : HttpRequest.BodyPublishers.ofString(body));
      return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpSession session() {
      String id =
          cookies.getCookieStore().getCookies().stream()
              .filter(c -> c.getName().equals("JSESSIONID"))
              .findFirst()
              .orElseThrow()
              .getValue();
      HttpSession session = sessions.active.get(id);
      assertNotNull(session, "The cookie must resolve to the observed server session");
      return session;
    }
  }

  /** Test-only observation: no application endpoint, no production changes, no printed cookies. */
  static class SessionObservation implements HttpSessionListener, HttpSessionIdListener {
    final Map<String, HttpSession> active = new ConcurrentHashMap<>();

    public void sessionCreated(HttpSessionEvent e) {
      active.put(e.getSession().getId(), e.getSession());
    }

    public void sessionDestroyed(HttpSessionEvent e) {
      active.remove(e.getSession().getId());
    }

    public void sessionIdChanged(HttpSessionEvent e, String oldId) {
      active.remove(oldId);
      active.put(e.getSession().getId(), e.getSession());
    }
  }

  @TestConfiguration(proxyBeanMethods = false)
  static class ObservationConfiguration {
    @Bean
    SessionObservation sessionObservation() {
      return new SessionObservation();
    }

    @Bean
    ServletListenerRegistrationBean<SessionObservation> sessionObserverRegistration(
        SessionObservation observer) {
      return new ServletListenerRegistrationBean<>(observer);
    }
  }
}
