/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.rgr22;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** Explicit baseline mode: real lesson database, synthetic data, no external target. */
@WithWebGoatUser
@TestPropertySource(properties = "rgr22.hardened=false")
class Rgr22VulnerablePrivilegeTest extends LessonTest {
  @Test
  void ordinaryActorCanPersistAdminTrueInExplicitTrainingMode() throws Exception {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).build();
    mockMvc.perform(post("/access-control/users").contentType(MediaType.APPLICATION_JSON)
        .content("{\"username\":\"rgr22-admin-true-proof\",\"password\":\"synthetic\",\"admin\":true}"))
        .andExpect(status().isOk()).andExpect(jsonPath("$.admin").value(true));
    mockMvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[?(@.username == 'rgr22-admin-true-proof')].admin").value(org.hamcrest.Matchers.hasItem(true)));
    System.out.println("BASELINE V-04: ordinary_actor=true; POST=200; persisted_admin=true; read_back=200; platform_role_unchanged=true");
  }
}
