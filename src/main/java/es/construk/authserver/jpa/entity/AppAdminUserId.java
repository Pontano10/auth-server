package es.construk.authserver.jpa.entity;

import jakarta.persistence.Embeddable;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;

@Getter
@Setter
@Embeddable
public class AppAdminUserId implements Serializable {
    private Long appId;
    private String userId;

    public AppAdminUserId() {
    }

    public AppAdminUserId(Long appId, String userId) {
        this.appId = appId;
        this.userId = userId;
    }

    @Override
    public boolean equals(Object o) {
        if (o == null || getClass() != o.getClass()) return false;

        AppAdminUserId that = (AppAdminUserId) o;
        return appId.equals(that.appId) && userId.equals(that.userId);
    }

    @Override
    public int hashCode() {
        int result = appId.hashCode();
        result = 31 * result + userId.hashCode();
        return result;
    }
}

