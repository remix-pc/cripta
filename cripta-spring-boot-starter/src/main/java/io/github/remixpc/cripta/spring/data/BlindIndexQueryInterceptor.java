package io.github.remixpc.cripta.spring.data;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.hibernate.BlindIndexes;
import io.github.remixpc.cripta.hibernate.SearchIndexes;
import io.github.remixpc.cripta.SearchKind;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Path;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.dao.IncorrectResultSizeDataAccessException;
import org.springframework.data.core.PropertyPath;
import org.springframework.data.domain.Sort;
import org.springframework.data.repository.core.RepositoryInformation;
import org.springframework.data.repository.query.parser.Part;
import org.springframework.data.repository.query.parser.PartTree;

import java.lang.reflect.Method;
import java.lang.reflect.ParameterizedType;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Runs derived queries such as {@code findByEmail(String)} on the blind index when {@code email} is encrypted and has a
 * {@code @BlindIndex}: the argument is normalized and indexed, and the query compares the index column. Methods that
 * touch no blind-indexed property are left to Spring Data. Unsupported shapes fail at startup with a hint.
 */
final class BlindIndexQueryInterceptor implements MethodInterceptor {
    private static final Set<Part.Type> BLIND_TYPES = EnumSet.of(Part.Type.SIMPLE_PROPERTY,
            Part.Type.NEGATING_SIMPLE_PROPERTY, Part.Type.IN, Part.Type.NOT_IN, Part.Type.IS_NULL, Part.Type.IS_NOT_NULL);
    private static final Set<Part.Type> OTHER_TYPES = EnumSet.of(Part.Type.SIMPLE_PROPERTY,
            Part.Type.NEGATING_SIMPLE_PROPERTY, Part.Type.IN, Part.Type.NOT_IN, Part.Type.IS_NULL, Part.Type.IS_NOT_NULL,
            Part.Type.TRUE, Part.Type.FALSE, Part.Type.GREATER_THAN, Part.Type.GREATER_THAN_EQUAL,
            Part.Type.LESS_THAN, Part.Type.LESS_THAN_EQUAL, Part.Type.BEFORE, Part.Type.AFTER);

    /** {@code searchParts}: part -> search index field, for StartingWith / Containing on encrypted fields. */
    private record Plan(PartTree tree, Map<Part, String> blindParts, Map<Part, String> searchParts,
                        Class<?> resultKind, int sortParam) {
    }

    private record Search(String property, String indexField, String query) {
    }

    private final Class<?> domainType;
    private final Supplier<EntityManager> entityManager;
    private final Map<Method, Plan> plans = new ConcurrentHashMap<>();

    BlindIndexQueryInterceptor(RepositoryInformation info, Supplier<EntityManager> entityManager) {
        this.domainType = info.getDomainType();
        this.entityManager = entityManager;
        for (Method method : info.getQueryMethods()) {
            plan(method).ifPresent(p -> plans.put(method, p));
        }
    }

    boolean isActive() {
        return !plans.isEmpty();
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        Plan plan = plans.get(invocation.getMethod());
        return plan == null ? invocation.proceed() : execute(plan, invocation.getArguments());
    }

    private Optional<Plan> plan(Method method) {
        if (method.isAnnotationPresent(org.springframework.data.jpa.repository.Query.class)) {
            return Optional.empty();
        }
        PartTree tree;
        try {
            tree = new PartTree(method.getName(), domainType);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        Map<Part, String> blind = new ConcurrentHashMap<>();
        for (Part part : tree.getParts()) {
            PropertyPath path = part.getProperty();
            if (!path.hasNext()) {
                BlindIndexes.indexFieldFor(domainType, path.getSegment()).ifPresent(index -> blind.put(part, index));
            }
        }
        Map<Part, String> search = new ConcurrentHashMap<>();
        for (Part part : tree.getParts()) {
            PropertyPath path = part.getProperty();
            Optional<String> index = path.hasNext() ? Optional.empty() : switch (part.getType()) {
                case STARTING_WITH -> SearchIndexes.indexFieldFor(domainType, path.getSegment(), SearchKind.PREFIX);
                case CONTAINING -> SearchIndexes.indexFieldFor(domainType, path.getSegment(),
                        SearchKind.WORD_PREFIXES, SearchKind.WORDS);
                default -> Optional.empty();
            };
            index.ifPresent(i -> {
                search.put(part, i);
                blind.remove(part);
            });
        }
        if (blind.isEmpty() && search.isEmpty()) {
            return Optional.empty();
        }
        String where = domainType.getSimpleName() + "Repository." + method.getName();
        if (!search.isEmpty() && tree.stream().count() > 1) {
            throw unsupported(where, "Or together with a search (StartingWith/Containing)");
        }
        for (Part part : tree.getParts()) {
            if (search.containsKey(part)) {
                continue;
            }
            Set<Part.Type> allowed = blind.containsKey(part) ? BLIND_TYPES : OTHER_TYPES;
            if (!allowed.contains(part.getType())) {
                throw unsupported(where, "condition " + part.getType() + " on " + part.getProperty().toDotPath());
            }
            if (!blind.containsKey(part) && part.shouldIgnoreCase() == Part.IgnoreCaseType.ALWAYS) {
                throw unsupported(where, "IgnoreCase on " + part.getProperty().toDotPath());
            }
        }
        if (tree.isDelete()) {
            throw unsupported(where, "delete queries");
        }
        int sortParam = -1;
        Class<?>[] params = method.getParameterTypes();
        for (int i = 0; i < params.length; i++) {
            if (Sort.class.isAssignableFrom(params[i])) {
                sortParam = i;
            } else if (org.springframework.data.domain.Pageable.class.isAssignableFrom(params[i])
                    || org.springframework.data.domain.Limit.class.isAssignableFrom(params[i])) {
                throw unsupported(where, "Pageable or Limit parameters");
            }
        }
        Class<?> kind = resultKind(method, tree, where);
        return Optional.of(new Plan(tree, Map.copyOf(blind), Map.copyOf(search), kind, sortParam));
    }

    private Class<?> resultKind(Method method, PartTree tree, String where) {
        Class<?> type = method.getReturnType();
        if (tree.isCountProjection() || tree.isExistsProjection()) {
            return type;
        }
        if (type == Optional.class || Collection.class.isAssignableFrom(type) || type == Iterable.class
                || type == Stream.class) {
            if (!(method.getGenericReturnType() instanceof ParameterizedType pt)
                    || pt.getActualTypeArguments()[0] != domainType) {
                throw unsupported(where, "projections; return the entity type");
            }
            return type;
        }
        if (type == domainType) {
            return type;
        }
        throw unsupported(where, "return type " + type.getSimpleName());
    }

    private static CriptaException unsupported(String where, String what) {
        return new CriptaException(where + " uses a blind-indexed property with " + what + ", which cripta cannot "
                + "run automatically. Use @Query and pass BlindIndexes.of(Entity.class, \"indexField\", value).");
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private Object execute(Plan plan, Object[] args) {
        EntityManager em = entityManager.get();
        CriteriaBuilder cb = em.getCriteriaBuilder();
        PartTree tree = plan.tree();
        boolean count = tree.isCountProjection();
        boolean exists = tree.isExistsProjection();
        CriteriaQuery query = count && plan.searchParts().isEmpty() ? cb.createQuery(Long.class)
                : cb.createQuery(domainType);
        Root root = query.from(domainType);

        int arg = 0;
        List<Search> searches = new ArrayList<>();
        List<Predicate> ors = new ArrayList<>();
        for (PartTree.OrPart or : tree) {
            List<Predicate> ands = new ArrayList<>();
            for (Part part : or) {
                String searchIndex = plan.searchParts().get(part);
                if (searchIndex != null) {
                    while (arg == plan.sortParam()) {
                        arg++;
                    }
                    Object searched = args[arg++];
                    if (!(searched instanceof String text)) {
                        throw new CriptaException("Searches take a String argument");
                    }
                    searches.add(new Search(part.getProperty().getSegment(), searchIndex, text));
                    for (String pattern : SearchIndexes.likePatterns(domainType, searchIndex, text)) {
                        ands.add(cb.like(root.get(searchIndex), pattern));
                    }
                    continue;
                }
                String index = plan.blindParts().get(part);
                Path path = index != null ? root.get(index) : path(root, part.getProperty());
                Object value = null;
                if (part.getNumberOfArguments() > 0) {
                    while (arg == plan.sortParam()) {
                        arg++;
                    }
                    value = args[arg++];
                    if (index != null) {
                        value = toIndex(index, value);
                    }
                }
                ands.add(predicate(cb, part.getType(), path, value));
            }
            ors.add(cb.and(ands.toArray(Predicate[]::new)));
        }
        query.where(cb.or(ors.toArray(Predicate[]::new)));

        if (!searches.isEmpty()) {
            return executeFiltered(plan, em, query, root, searches, args);
        }
        if (count) {
            query.select(tree.isDistinct() ? cb.countDistinct(root) : cb.count(root));
            Long n = (Long) em.createQuery(query).getSingleResult();
            Class<?> kind = plan.resultKind();
            return kind == int.class || kind == Integer.class ? (Object) n.intValue() : n;
        }
        query.distinct(tree.isDistinct());
        Sort sort = tree.getSort();
        if (plan.sortParam() >= 0 && args[plan.sortParam()] != null) {
            sort = sort.and((Sort) args[plan.sortParam()]);
        }
        List orders = new ArrayList<>();
        for (Sort.Order order : sort) {
            Expression e = path(root, PropertyPath.from(order.getProperty(), domainType));
            orders.add(order.isAscending() ? cb.asc(e) : cb.desc(e));
        }
        query.orderBy(orders);
        TypedQuery typed = em.createQuery(query);
        if (exists) {
            return !typed.setMaxResults(1).getResultList().isEmpty();
        }
        if (tree.isLimiting()) {
            typed.setMaxResults(tree.getMaxResults());
        }
        List result = typed.getResultList();
        Class<?> kind = plan.resultKind();
        if (kind == domainType || kind == Optional.class) {
            if (result.size() > 1 && !tree.isLimiting()) {
                throw new IncorrectResultSizeDataAccessException(1, result.size());
            }
            Object single = result.isEmpty() ? null : result.get(0);
            return kind == Optional.class ? Optional.ofNullable(single) : single;
        }
        return kind == Stream.class ? result.stream() : result;
    }

    /**
     * Token searches can return false positives (cut queries, short tokens), so the rows are filtered after
     * decrypting; counts, exists and limits are applied after the filter.
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private Object executeFiltered(Plan plan, EntityManager em, CriteriaQuery query, Root root, List<Search> searches,
                                   Object[] args) {
        PartTree tree = plan.tree();
        CriteriaBuilder cb = em.getCriteriaBuilder();
        Sort sort = tree.getSort();
        if (plan.sortParam() >= 0 && args[plan.sortParam()] != null) {
            sort = sort.and((Sort) args[plan.sortParam()]);
        }
        query.select(root).distinct(tree.isDistinct());
        List orders = new ArrayList<>();
        for (Sort.Order order : sort) {
            Expression e = path(root, PropertyPath.from(order.getProperty(), domainType));
            orders.add(order.isAscending() ? cb.asc(e) : cb.desc(e));
        }
        query.orderBy(orders);
        List<Object> rows = new ArrayList<>();
        for (Object row : em.createQuery(query).getResultList()) {
            var fields = org.springframework.beans.PropertyAccessorFactory.forDirectFieldAccess(row);
            if (searches.stream().allMatch(s -> SearchIndexes.matches(domainType, s.indexField(),
                    (String) fields.getPropertyValue(s.property()), s.query()))) {
                rows.add(row);
            }
        }
        if (tree.isCountProjection()) {
            Class<?> kind = plan.resultKind();
            return kind == int.class || kind == Integer.class ? (Object) rows.size() : (Object) (long) rows.size();
        }
        if (tree.isExistsProjection()) {
            return !rows.isEmpty();
        }
        if (tree.isLimiting() && rows.size() > tree.getMaxResults()) {
            rows = rows.subList(0, tree.getMaxResults());
        }
        Class<?> kind = plan.resultKind();
        if (kind == domainType || kind == Optional.class) {
            if (rows.size() > 1) {
                throw new IncorrectResultSizeDataAccessException(1, rows.size());
            }
            Object single = rows.isEmpty() ? null : rows.get(0);
            return kind == Optional.class ? Optional.ofNullable(single) : single;
        }
        return kind == Stream.class ? rows.stream() : rows;
    }

    private Object toIndex(String indexField, Object value) {
        if (value instanceof Collection<?> values) {
            return values.stream().map(v -> toIndex(indexField, v)).toList();
        }
        if (value != null && !(value instanceof String)) {
            throw new CriptaException("Blind index lookups take String arguments");
        }
        return BlindIndexes.of(domainType, indexField, (String) value);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Path path(Root root, PropertyPath property) {
        Path path = root.get(property.getSegment());
        PropertyPath next = property;
        while (next.hasNext()) {
            next = next.next();
            path = path.get(next.getSegment());
        }
        return path;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Predicate predicate(CriteriaBuilder cb, Part.Type type, Path path, Object value) {
        return switch (type) {
            case SIMPLE_PROPERTY -> value == null ? cb.isNull(path) : cb.equal(path, value);
            case NEGATING_SIMPLE_PROPERTY -> value == null ? cb.isNotNull(path) : cb.notEqual(path, value);
            case IN -> path.in((Collection<?>) value);
            case NOT_IN -> cb.not(path.in((Collection<?>) value));
            case IS_NULL -> cb.isNull(path);
            case IS_NOT_NULL -> cb.isNotNull(path);
            case TRUE -> cb.isTrue(path);
            case FALSE -> cb.isFalse(path);
            case GREATER_THAN, AFTER -> cb.greaterThan((Expression<Comparable>) path, (Comparable) value);
            case GREATER_THAN_EQUAL -> cb.greaterThanOrEqualTo((Expression<Comparable>) path, (Comparable) value);
            case LESS_THAN, BEFORE -> cb.lessThan((Expression<Comparable>) path, (Comparable) value);
            case LESS_THAN_EQUAL -> cb.lessThanOrEqualTo((Expression<Comparable>) path, (Comparable) value);
            default -> throw new IllegalStateException("Unexpected " + type);
        };
    }
}
