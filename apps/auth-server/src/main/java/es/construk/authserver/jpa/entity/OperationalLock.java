package es.construk.authserver.jpa.entity;

import jakarta.persistence.*;

/** Persistent mutex shared by all server instances. Rows are created by the initial schema. */
@Entity
@Table(name = "oidc_operational_lock")
public class OperationalLock {
  @Id
  @Column(length = 50)
  private String name;

  protected OperationalLock() {}

  public OperationalLock(String name) {
    this.name = name;
  }
}
