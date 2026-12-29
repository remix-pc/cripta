package io.github.remixpc.cripta.jackson2;

import com.fasterxml.jackson.annotation.JacksonAnnotationsInside;
import io.github.remixpc.cripta.JsonEncrypted;
import java.lang.annotation.*;

/** Fail closed with this Jackson generation's default annotation processing, even without the Cripta module. */
@Target({ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
@JacksonAnnotationsInside
@JsonEncrypted
public @interface ProtectedJson {}
