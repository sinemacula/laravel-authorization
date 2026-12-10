# Contributing

Contributions are welcome via GitHub pull requests. This guide covers the expectations for working on this package.

## Requirements

- PHP 8.3+
- Composer 2

## Getting Started

```bash
git clone git@github.com:sinemacula/laravel-authorization.git
cd laravel-authorization
composer install
```

## Development Workflow

### Branching

Branch from `master` using the appropriate prefix:

| Prefix      | Purpose                          |
|-------------|----------------------------------|
| `feature/`  | New functionality                |
| `bugfix/`   | Bug fixes                        |
| `hotfix/`   | Urgent production fixes          |
| `refactor/` | Refactoring without new features |
| `test/`     | Test-only changes                |
| `docs/`     | Documentation-only changes       |
| `chore/`    | Tooling, CI, dependencies        |

### Commits

This project uses [Conventional Commits](https://www.conventionalcommits.org/). Prefix your commit messages accordingly:

```text
feat: add wildcard matching for policy resource patterns
fix: preserve explicit-deny precedence across RBAC fall-through
test: add evaluator query budget for many-policy principals
chore: update qlty configuration
```

Pull request titles must follow the same convention - and they are the ones that matter most: PRs are
squash-merged, so the title becomes the commit on `master`, and release-please derives the changelog and
the next version from those commits.

### Code Quality

All code must pass static analysis before submission:

```bash
composer check    # Static analysis and lint checks via qlty (PHPStan, PHP-CS-Fixer, CodeSniffer)
composer format   # Format the codebase via qlty
composer smells   # Advisory code smells (duplication, complexity)
```

### Testing

Run the full test suite before submitting:

```bash
composer test                 # Run the test suite in parallel using Paratest
composer test:coverage        # With clover coverage report
composer test:mutation        # Mutation gate scoped to your diff against master
composer test:mutation:full   # Full mutation run, no threshold
```

The coverage scripts run each Paratest worker with OPcache on and its optimiser off. Without OPcache, PHP folds another
class's constant into a `match` only when that class is already loaded, so workers that load classes in a different
order compile the same file differently and the merged report disagrees with itself.

The scheduled full mutation run records coverage once with `composer test:mutation:coverage`, then splits the source
into four parts that each run `composer test:mutation:full -- --coverage=build/mutation-coverage --skip-initial-tests`
with a `--filter` naming their files.

Individual suites:

```bash
composer test:unit          # Unit tests
composer test:feature       # Feature tests
composer test:integration   # Integration tests
composer test:performance   # Performance budget tests
```

Single test file or method:

```bash
vendor/bin/phpunit tests/Unit/Evaluation/PolicyEvaluatorTest.php
vendor/bin/phpunit --filter testMethodName tests/Unit/SomeTest.php
```

### Benchmarks

```bash
composer bench      # PHPBench hot-path benchmarks
composer bench:ci   # PHPBench with CI artifact dump
```

### Standards

- PHPStan level 9 compliance
- Full type hints on all public method parameters and return types
- PHPDoc on all methods and classes
- New code is expected to ship with tests covering the behavioural surface; the package's mutation-testing gate
  (`composer test:mutation`) is the enforced floor. Behaviour that spans a decision (the Gate, middleware, Blade
  directives, policy evaluation, events) should be covered by integration tests that exercise the package the way a
  consuming application does.

## Pull Requests

- Title the PR as a Conventional Commit - the squash-merge makes it the commit that drives the changelog
- Keep changes minimal and scoped to a single concern
- Do not change static analysis or formatting configuration without prior discussion
