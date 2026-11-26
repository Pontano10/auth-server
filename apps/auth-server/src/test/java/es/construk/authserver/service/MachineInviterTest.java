package es.construk.authserver.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** El invitador de una máquina cabe siempre en la columna de 64 caracteres (P2.23). */
class MachineInviterTest {
  @Test
  void elIdentificadorDelClienteSeRecortaParaCaberEnLaColumna() {
    assertThat(InvitationService.machineInviter("bff")).isEqualTo("client:bff");
    assertThat(InvitationService.machineInviter(null)).isEqualTo("client:");
    assertThat(InvitationService.machineInviter("x".repeat(80))).hasSize(64);
  }
}
