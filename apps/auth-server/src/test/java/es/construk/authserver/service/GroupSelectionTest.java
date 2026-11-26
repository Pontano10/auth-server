package es.construk.authserver.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.entity.GroupMode;
import es.construk.authserver.jpa.entity.UserGroup;
import es.construk.authserver.jpa.repository.ClientRepository;
import es.construk.authserver.jpa.repository.UserGroupRepository;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Reglas puras del multigrupo (P2.22): qué scopes acepta un cliente según su modo. */
class GroupSelectionTest {

  private static Client client(GroupMode mode) {
    Client c = new Client();
    c.setGroupMode(mode);
    return c;
  }

  @Test
  void soloLosModosSwitchYChooseSonSeleccionables() {
    assertThat(GroupSelection.selectable(null)).isFalse();
    assertThat(GroupSelection.selectable(client(null))).isFalse();
    assertThat(GroupSelection.selectable(client(GroupMode.ALL))).isFalse();
    assertThat(GroupSelection.selectable(client(GroupMode.SWITCH))).isTrue();
    assertThat(GroupSelection.selectable(client(GroupMode.CHOOSE))).isTrue();
  }

  @Test
  void manipulaElSelectorDelScope() {
    assertThat(GroupSelection.withoutSelectors(null)).isNull();
    assertThat(GroupSelection.withoutSelectors("openid group:a1 attributes"))
        .isEqualTo("openid attributes");
    assertThat(GroupSelection.selected("openid group:a1")).isEqualTo("a1");
    assertThat(GroupSelection.selected("openid")).isNull();
    assertThat(GroupSelection.selected("group:a1 group:b2")).isNull();
    assertThat(GroupSelection.withSelector("openid group:a1", null)).isEqualTo("openid");
    assertThat(GroupSelection.withSelector("openid group:a1", "b2")).isEqualTo("openid group:b2");
    assertThat(GroupSelection.withSelector("group:a1", "b2")).isEqualTo("group:b2");
  }

  @Test
  void enModoAllSoloValenLosScopesExactosDelCliente() {
    Client all = client(GroupMode.ALL);
    Set<String> allowed = Set.of("openid", "group:a1");
    assertThat(GroupSelection.allowed(all, allowed, Set.of("openid", "group:a1"))).isTrue();
    assertThat(GroupSelection.allowed(all, allowed, Set.of("openid", "group:b2"))).isFalse();
  }

  @Test
  void enModoSeleccionableAceptaUnSoloSelectorBienFormado() {
    Client sw = client(GroupMode.SWITCH);
    Set<String> allowed = Set.of("openid", "attributes");
    assertThat(GroupSelection.allowed(sw, allowed, Set.of("openid", "group:cualquiera")))
        .isTrue();
    assertThat(GroupSelection.allowed(sw, allowed, Set.of("openid"))).isTrue();
    assertThat(GroupSelection.allowed(sw, allowed, Set.of("openid", "group:a1", "group:b2")))
        .isFalse();
    assertThat(GroupSelection.allowed(sw, allowed, Set.of("group:Mal Formado"))).isFalse();
    assertThat(GroupSelection.allowed(sw, allowed, Set.of("email", "group:a1"))).isFalse();
  }

  @Test
  void modoYPertenenciaSeLeenDelServidor() {
    UserGroupRepository groups = mock(UserGroupRepository.class);
    ClientRepository clients = mock(ClientRepository.class);
    GroupSelection selection = new GroupSelection(groups, clients);
    when(clients.findById("c1")).thenReturn(Optional.of(client(GroupMode.CHOOSE)));
    when(clients.findById("nadie")).thenReturn(Optional.empty());
    UserGroup g = new UserGroup();
    g.setSlug("dipu-cadiz");
    when(groups.findActiveForUser("u1")).thenReturn(List.of(g));

    assertThat(selection.modeOf(null)).isEqualTo(GroupMode.ALL);
    assertThat(selection.modeOf("nadie")).isEqualTo(GroupMode.ALL);
    assertThat(selection.modeOf("c1")).isEqualTo(GroupMode.CHOOSE);
    assertThat(selection.activeGroups(null)).isEmpty();
    assertThat(selection.isActiveMember("u1", "dipu-cadiz")).isTrue();
    assertThat(selection.isActiveMember("u1", "otro")).isFalse();
    assertThat(selection.isActiveMember("u1", null)).isFalse();
  }
}
