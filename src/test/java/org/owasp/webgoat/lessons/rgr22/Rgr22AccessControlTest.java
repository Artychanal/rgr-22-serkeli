/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.rgr22;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.net.URI;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.CurrentUsername;
import org.owasp.webgoat.container.session.LessonSession;
import org.owasp.webgoat.lessons.idor.*;
import org.owasp.webgoat.lessons.missingac.*;
import org.owasp.webgoat.lessons.pathtraversal.ProfileUploadRetrieval;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.*;

class Rgr22AccessControlTest {
  private final LessonSession session = new LessonSession();
  private final MissingAccessControlUserRepository repository = mock(MissingAccessControlUserRepository.class);
  private MockMvc mvc;
  @TempDir Path directory;

  @BeforeEach void setup() {
    authenticate("student", "WEBGOAT_USER");
    session.setValue("idor-authenticated-as", "tom");
    session.setValue("idor-authenticated-user-id", "2342384");
    var view = new IDORViewOtherProfile(session);
    var edit = new IDOREditOtherProfile(session);
    var users = new MissingFunctionACUsers(repository);
    var files = new ProfileUploadRetrieval(directory.toString());
    files.initAssignment();
    // Supports running this identical regression suite against the upstream baseline.
    for (Object controller : List.of(view, edit, users, files)) {
      if (Arrays.stream(controller.getClass().getDeclaredFields()).anyMatch(f -> f.getName().equals("hardened"))) {
        ReflectionTestUtils.setField(controller, "hardened", true);
      }
    }
    mvc = MockMvcBuilders.standaloneSetup(view, edit, users, files)
        .setCustomArgumentResolvers(new HandlerMethodArgumentResolver() {
          public boolean supportsParameter(MethodParameter p) { return p.hasParameterAnnotation(CurrentUsername.class); }
          public Object resolveArgument(MethodParameter p, ModelAndViewContainer m, NativeWebRequest r,
              org.springframework.web.bind.support.WebDataBinderFactory b) { return r.getHeader("X-Test-Username"); }
        }).build();
    when(repository.findByUsername("student")).thenReturn(new User("student", "synthetic", false));
    when(repository.findByUsername("admin")).thenReturn(new User("admin", "synthetic", true));
  }

  @Test void v01RejectOtherProfile() throws Exception {
    mvc.perform(get("/IDOR/profile/2342388")).andExpect(status().isForbidden());
  }
  @Test void v01RejectMissingLogin() throws Exception {
    session.setValue("idor-authenticated-as", null);
    session.setValue("idor-authenticated-user-id", null);
    mvc.perform(get("/IDOR/profile/2342384")).andExpect(status().isForbidden());
  }
  @Test void v01AllowOwnProfile() throws Exception {
    mvc.perform(get("/IDOR/profile/2342384")).andExpect(status().isOk())
        .andExpect(jsonPath("$.output", containsString("Tom Cat")));
  }
  @ParameterizedTest @ValueSource(strings = {
      "{\"userId\":\"2342388\",\"color\":\"red\",\"role\":1}", "{\"color\":\"red\",\"role\":1}"})
  void v02RejectOtherWithoutWriting(String body) throws Exception {
    mvc.perform(put("/IDOR/profile/2342388").contentType(MediaType.APPLICATION_JSON).content(body))
        .andExpect(status().isForbidden());
    assertNull(session.getValue("idor-updated-other-profile"));
    assertNull(session.getValue("idor-updated-own-profile"));
  }
  @Test void v02RejectMismatchedId() throws Exception {
    mvc.perform(put("/IDOR/profile/2342384").contentType(MediaType.APPLICATION_JSON)
        .content("{\"userId\":\"2342388\",\"color\":\"green\",\"role\":3}"))
        .andExpect(status().isBadRequest());
    assertNull(session.getValue("idor-updated-own-profile"));
  }
  @Test void v02RejectRoleChange() throws Exception {
    mvc.perform(put("/IDOR/profile/2342384").contentType(MediaType.APPLICATION_JSON)
        .content("{\"userId\":\"2342384\",\"color\":\"green\",\"role\":1}"))
        .andExpect(status().isForbidden());
    assertNull(session.getValue("idor-updated-own-profile"));
  }
  @Test void v02AllowOwnColorAndReadBack() throws Exception {
    mvc.perform(put("/IDOR/profile/2342384").contentType(MediaType.APPLICATION_JSON)
        .content("{\"userId\":\"2342384\",\"color\":\"green\",\"role\":3}"))
        .andExpect(status().isOk());
    mvc.perform(get("/IDOR/profile/2342384")).andExpect(status().isOk())
        .andExpect(jsonPath("$.output", containsString("color=green")))
        .andExpect(jsonPath("$.output", containsString("role=3")));
  }
  @Test void v03RejectOrdinaryJsonRead() throws Exception {
    mvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON)
        .header("X-Test-Username", "student")).andExpect(status().isForbidden());
    verify(repository, never()).findAllUsers();
  }
  @Test void v03RejectOrdinaryHtmlRead() throws Exception {
    mvc.perform(get("/access-control/users").header("X-Test-Username", "student"))
        .andExpect(status().isForbidden());
    verify(repository, never()).findAllUsers();
  }
  @Test void v03AllowAdminRead() throws Exception {
    authenticate("admin", "WEBGOAT_ADMIN");
    when(repository.findAllUsers()).thenReturn(List.of(new User("fixture", "synthetic", false)));
    mvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON)
        .header("X-Test-Username", "admin")).andExpect(status().isOk())
        .andExpect(jsonPath("$[0].username").value("fixture"));
  }
  @ParameterizedTest @ValueSource(strings = {"/access-control/users", "/access-control/users-admin-fix"})
  void v04RejectOrdinaryWriteBothRoutes(String route) throws Exception {
    mvc.perform(post(route).contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "student")
        .content("{\"username\":\"fixture\",\"password\":\"synthetic\",\"admin\":false}"))
        .andExpect(status().isForbidden());
    verify(repository, never()).save(any());
  }
  @Test void v04AllowAdminWrite() throws Exception {
    authenticate("admin", "WEBGOAT_ADMIN");
    mvc.perform(post("/access-control/users").contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "admin")
        .content("{\"username\":\"fixture\",\"password\":\"synthetic\",\"admin\":false}"))
        .andExpect(status().isOk()).andExpect(jsonPath("$.username").value("fixture"));
    verify(repository).save(any());
  }
  @ParameterizedTest @ValueSource(strings = {"../../path-traversal-secret",
      "%2E%2E%2F%2E%2E%2Fpath-traversal-secret", "%252E%252E%252Fpath-traversal-secret", "%2E%2E%2F%2E%2E%2F"})
  void v05RejectOutsideAllowlist(String id) throws Exception {
    mvc.perform(get(new URI("/PathTraversal/random-picture?id=" + id)))
        .andExpect(status().isBadRequest())
        .andExpect(content().string(org.hamcrest.Matchers.not(containsString("You found it"))));
  }
  @Test void v05AllowImage() throws Exception {
    mvc.perform(get("/PathTraversal/random-picture?id=1")).andExpect(status().isOk())
        .andExpect(content().contentTypeCompatibleWith(MediaType.IMAGE_JPEG));
  }
  @Test void v05RejectUnknownIdWithoutListing() throws Exception {
    mvc.perform(get("/PathTraversal/random-picture?id=999")).andExpect(status().isNotFound())
        .andExpect(content().string(""));
  }

  @AfterEach void clearAuthentication() { SecurityContextHolder.clearContext(); }
  private void authenticate(String name, String authority) {
    SecurityContextHolder.getContext().setAuthentication(
        new UsernamePasswordAuthenticationToken(name, "unused", List.of(new SimpleGrantedAuthority(authority))));
  }
  @ParameterizedTest @ValueSource(strings = {"/access-control/users", "/access-control/users-admin-fix"})
  void mutableLessonAdminCannotAuthorizeReadsOrWrites(String route) throws Exception {
    when(repository.findByUsername("student")).thenReturn(new User("student", "synthetic", true));
    mvc.perform(get(route).contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "student"))
        .andExpect(status().isForbidden());
    mvc.perform(post(route).contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "student")
        .content("{\"username\":\"fixture-admin\",\"password\":\"synthetic\",\"admin\":true}"))
        .andExpect(status().isForbidden());
    verify(repository, never()).findAllUsers();
    verify(repository, never()).save(any());
  }
  @Test void missingServerIdentityCannotAuthorize() throws Exception {
    SecurityContextHolder.clearContext();
    mvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "admin"))
        .andExpect(status().isForbidden());
  }
  @Test void mismatchedServerIdentityCannotAuthorize() throws Exception {
    authenticate("admin", "WEBGOAT_ADMIN");
    mvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON).header("X-Test-Username", "student"))
        .andExpect(status().isForbidden());
  }
}
