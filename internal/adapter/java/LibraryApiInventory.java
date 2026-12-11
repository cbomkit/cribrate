/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.JarFile;

/** Standard-JDK public API inventory used by the standalone CLI's Java adapter. */
public final class LibraryApiInventory {
    private final Map<String, List<String>> hierarchy = new TreeMap<>();
    private final List<Map<String, Object>> types = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException("Expected JAR, output, namespace prefixes");
        }
        new LibraryApiInventory().write(Path.of(args[0]), Path.of(args[1]), args[2].split(","));
    }

    private void write(Path artifact, Path output, String[] prefixes) throws Exception {
        // Read API metadata through an isolated loader for this exact artifact.
        List<Map<String, Object>> members = new ArrayList<>();
        List<String> classNames;
        String artifactVersion = null;
        try (var jar = new JarFile(artifact.toFile(), true, JarFile.OPEN_READ, Runtime.version());
                var loader = new URLClassLoader(new URL[] {artifact.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            if (jar.getManifest() != null) {
                artifactVersion =
                        jar.getManifest().getMainAttributes().getValue("Implementation-Version");
                if (artifactVersion == null) {
                    artifactVersion =
                            jar.getManifest().getMainAttributes().getValue("Bundle-Version");
                }
            }
            classNames =
                    jar.versionedStream()
                            .map(entry -> entry.getName())
                            .filter(name ->
                                    name.endsWith(".class") && !name.startsWith("META-INF/"))
                            .map(name -> name.substring(0, name.length() - 6).replace('/', '.'))
                            .sorted()
                            .distinct()
                            .toList();
            for (String name : classNames) {
                if (Arrays.stream(prefixes).anyMatch(name::startsWith)) {
                    exportType(Class.forName(name, false, loader), members);
                }
            }
        }

        // Write JSON using the standard JDK so the adapter needs no detector classes or JARs.
        Map<String, Object> inventory = new LinkedHashMap<>();
        inventory.put("artifactVersion", artifactVersion);
        inventory.put("javaVersion", System.getProperty("java.version"));
        inventory.put("classes", classNames);
        inventory.put("hierarchy", hierarchy);
        inventory.put("members", members);
        inventory.put("types", types);
        inventory.put("inventoryPrefixes", Arrays.asList(prefixes));
        Files.writeString(output, json(inventory));
    }

    private static String json(Object value) {
        // Serialize the limited JSON value types emitted by this inventory.
        if (value == null) {
            return "null";
        }
        if (value instanceof Boolean || value instanceof Number) {
            return value.toString();
        }
        if (value instanceof String text) {
            StringBuilder escaped = new StringBuilder("\"");
            for (int index = 0; index < text.length(); index++) {
                char character = text.charAt(index);
                switch (character) {
                    case '"' -> escaped.append("\\\"");
                    case '\\' -> escaped.append("\\\\");
                    default -> {
                        if (character < 32) {
                            escaped.append(String.format("\\u%04x", (int) character));
                        } else {
                            escaped.append(character);
                        }
                    }
                }
            }
            return escaped.append('"').toString();
        }
        if (value instanceof Map<?, ?> values) {
            List<String> entries = new ArrayList<>();
            values.forEach((key, item) -> entries.add(json(key.toString()) + ":" + json(item)));
            return "{" + String.join(",", entries) + "}";
        }
        if (value instanceof List<?> values) {
            return "["
                    + String.join(",", values.stream().map(LibraryApiInventory::json).toList())
                    + "]";
        }
        throw new IllegalArgumentException("Unsupported JSON value " + value.getClass());
    }

    private void exportType(Class<?> type, List<Map<String, Object>> members) {
        // Public nested types are usable only when every enclosing type is public too.
        for (Class<?> enclosing = type;
                enclosing != null;
                enclosing = enclosing.getEnclosingClass()) {
            if (!Modifier.isPublic(enclosing.getModifiers()) || enclosing.isSynthetic()) {
                return;
            }
        }
        recordHierarchy(type);
        Map<String, Object> descriptor = new LinkedHashMap<>();
        descriptor.put("name", type.getTypeName());
        descriptor.put("abstract", Modifier.isAbstract(type.getModifiers()));
        descriptor.put("interface", type.isInterface());
        descriptor.put("enum", type.isEnum());
        types.add(descriptor);

        // Include inherited public methods under the receiver type on which callers can use them.
        for (var method : type.getMethods()) {
            if (!method.isSynthetic()
                    && !method.isBridge()
                    && method.getDeclaringClass() != Object.class) {
                Map<String, Object> member =
                        addMember(
                                type,
                                method.getDeclaringClass(),
                                method.getName(),
                                method.getParameterTypes(),
                                "method",
                                members);
                member.put("static", Modifier.isStatic(method.getModifiers()));
                member.put("returnType", method.getReturnType().getTypeName());
                recordHierarchy(method.getReturnType());
            }
        }

        // Keep abstract constructors visible with an explicit exclusion reason.
        for (var constructor : type.getConstructors()) {
            if (!constructor.isSynthetic()) {
                Map<String, Object> member =
                        addMember(
                                type,
                                type,
                                "<init>",
                                constructor.getParameterTypes(),
                                "constructor",
                                members);
                if (Modifier.isAbstract(type.getModifiers())) {
                    member.put("exclusion", "Abstract types cannot be constructed directly");
                }
            }
        }
    }

    private Map<String, Object> addMember(
            Class<?> owner,
            Class<?> declaredBy,
            String name,
            Class<?>[] arguments,
            String kind,
            List<Map<String, Object>> members) {
        // Store erased JVM types and their ancestry for conservative signature matching.
        for (Class<?> argument : arguments) {
            recordHierarchy(argument);
        }
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("owner", owner.getTypeName());
        member.put("declaredBy", declaredBy.getTypeName());
        member.put("name", name);
        member.put("parameters", Arrays.stream(arguments).map(Class::getTypeName).toList());
        member.put("kind", kind);
        members.add(member);
        return member;
    }

    private void recordHierarchy(Class<?> type) {
        // Record direct parents once, including parameter types outside the selected namespaces.
        if (hierarchy.containsKey(type.getTypeName())) {
            return;
        }
        List<Class<?>> parents = new ArrayList<>(Arrays.asList(type.getInterfaces()));
        if (type.getSuperclass() != null) {
            parents.add(type.getSuperclass());
        } else if (type.isInterface()) {
            parents.add(Object.class);
        }
        hierarchy.put(type.getTypeName(), parents.stream().map(Class::getTypeName).toList());
        parents.forEach(this::recordHierarchy);
        if (type.isArray()) {
            recordHierarchy(type.getComponentType());
        }
    }
}
