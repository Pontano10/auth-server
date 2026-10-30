package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class PersonalDataPhotoTest {
  @Test
  void snapshotsPhotoBytesAtConstructionAndAccess() {
    byte[] source = {1, 2, 3};
    var photo = new PersonalDataService.Photo("image/png", source);

    source[0] = 9;
    byte[] returned = photo.data();
    assertArrayEquals(new byte[] {1, 2, 3}, returned);
    assertNotSame(source, returned);

    returned[1] = 8;
    assertArrayEquals(new byte[] {1, 2, 3}, photo.data());
  }

  @Test
  void preservesNullPhotoBytes() {
    assertNull(new PersonalDataService.Photo("image/png", null).data());
  }
}
