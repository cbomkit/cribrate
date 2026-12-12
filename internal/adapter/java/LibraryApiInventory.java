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
import java.io.File;
import java.lang.module.ModuleDescriptor;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Standard-JDK public API inventory used by the standalone CLI's Java adapter. */
public final class LibraryApiInventory {
    private final Map<String, List<String>> hierarchy = new TreeMap<>();
    private final List<Map<String, Object>> types = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        if (args.length != 3 && args.length != 4) {
            throw new IllegalArgumentException(
                    "Expected JAR or jrt:<modules>, output, namespace prefixes, optional classpath");
        }
        String classpath = args.length == 4 ? args[3] : "";
        new LibraryApiInventory().write(args[0], Path.of(args[1]), args[2].split(","), classpath);
    }

    private void write(String artifact, Path output, String[] prefixes, String classpath)
            throws Exception {
        // Read API metadata through an isolated loader for this exact artifact.
        List<Map<String, Object>> members = new ArrayList<>();
        List<String> classNames;
        String artifactVersion = null;
        if (artifact.startsWith("jrt:")) {
            // JDK modules are inspected in the running runtime, limited to exported packages.
            Set<String> exported = new TreeSet<>();
            List<String> names = new ArrayList<>();
            var jrt = FileSystems.getFileSystem(URI.create("jrt:/"));
            for (String moduleName : artifact.substring(4).split(",")) {
                var module =
                        ModuleLayer.boot()
                                .findModule(moduleName)
                                .orElseThrow(() ->
                                        new IllegalArgumentException(
                                                "JDK module " + moduleName + " is unavailable"));
                module.getDescriptor().exports().stream()
                        .filter(export -> !export.isQualified())
                        .map(ModuleDescriptor.Exports::source)
                        .forEach(exported::add);
                Path root = jrt.getPath("modules", moduleName);
                try (Stream<Path> files = Files.walk(root)) {
                    files.map(path -> root.relativize(path).toString())
                            .filter(name ->
                                    name.endsWith(".class") && !name.equals("module-info.class"))
                            .map(name -> name.substring(0, name.length() - 6).replace('/', '.'))
                            .forEach(names::add);
                }
            }
            classNames = names.stream().sorted().distinct().toList();
            artifactVersion =
                    Runtime.version().version().stream()
                            .map(String::valueOf)
                            .collect(Collectors.joining("."));
            for (String name : classNames) {
                int separator = name.lastIndexOf('.');
                String pkg = separator < 0 ? "" : name.substring(0, separator);
                if (exported.contains(pkg) && Arrays.stream(prefixes).anyMatch(name::startsWith)) {
                    exportType(Class.forName(name, false, ClassLoader.getPlatformClassLoader()), members);
                }
            }
        } else {
            Path jarPath = Path.of(artifact);
            List<URL> urls = new ArrayList<>();
            urls.add(jarPath.toUri().toURL());
            for (String entry : classpath.split(File.pathSeparator)) {
                if (!entry.isEmpty()) {
                    urls.add(Path.of(entry).toUri().toURL());
                }
            }
            try (var jar = new JarFile(jarPath.toFile(), true, JarFile.OPEN_READ, Runtime.version());
                    var loader =
                            new URLClassLoader(
                                    urls.toArray(URL[]::new), ClassLoader.getPlatformClassLoader())) {
                if (jar.getManifest() != null) {
                    artifactVersion =
                            jar.getManifest().getMainAttributes().getValue("Implementation-Version");
                    if (artifactVersion == null) {
                        artifactVersion =
                                jar.getManifest().getMainAttributes().getValue("Bundle-Version");
                    }
                }
                // Maven embeds the release in pom.properties when the manifest omits it.
                if (artifactVersion == null) {
                    var poms =
                            jar.stream()
                                    .filter(entry ->
                                            entry.getName().startsWith("META-INF/maven/")
                                                    && entry.getName().endsWith("/pom.properties"))
                                    .toList();
                    if (poms.size() == 1) {
                        var properties = new java.util.Properties();
                        try (var input = jar.getInputStream(poms.get(0))) {
                            properties.load(input);
                        }
                        artifactVersion = properties.getProperty("version");
                    }
                }
                classNames =
                        jar.versionedStream()
                                .map(entry -> entry.getName())
                                .filter(name ->
                                        name.endsWith(".class")
                                                && !name.startsWith("META-INF/")
                                                && !name.endsWith("module-info.class"))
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
        }

        // Write JSON using the standard JDK so the adapter needs no detector classes or JARs.
        Map<String, Object> inventory = new LinkedHashMap<>();
        inventory.put("artifactVersion", artifactVersion);
        inventory.put("javaVersion", System.getProperty("java.version"));
        inventory.put("javaHome", System.getProperty("java.home"));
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
        recordHierarchy(declaredBy);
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
