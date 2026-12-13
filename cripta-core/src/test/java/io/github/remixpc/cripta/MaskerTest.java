package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class MaskerTest {
    @Test
    void masksCommonFields() {
        assertThat(Masker.cpf("123.456.789-09")).isEqualTo("***.***.***-09");
        assertThat(Masker.email("maria.silva@gmail.com")).isEqualTo("m***@gmail.com");
        assertThat(Masker.card("4111 1111 1111 1234")).isEqualTo("**** **** **** 1234");
        assertThat(Masker.phone("(11) 98765-4321")).isEqualTo("*******4321");
    }

    @Test
    void invalidInputIsFullyMasked() {
        assertThat(Masker.cpf("123")).isEqualTo("***");
        assertThat(Masker.email("semarroba")).isEqualTo("********");
        assertThat(Masker.cpf(null)).isNull();
    }
}
