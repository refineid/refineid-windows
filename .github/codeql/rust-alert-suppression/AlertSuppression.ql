/**
 * Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
 *
 * @name Alert suppression
 * @description Generates information about inline `codeql[...]` alert suppressions for Rust.
 * @kind alert-suppression
 * @id rust/alert-suppression
 */

private import codeql.util.suppression.AlertSuppression as AS
private import rust

/** An AST node other than a comment, used to verify suppression comments stand alone on their line. */
class NonCommentAstNode extends AstNode {
  NonCommentAstNode() { not this instanceof Comment }

  predicate hasLocationInfo(
    string filepath, int startline, int startcolumn, int endline, int endcolumn
  ) {
    this.getLocation().hasLocationInfo(filepath, startline, startcolumn, endline, endcolumn)
  }
}

/** A single-line Rust comment for `AlertSuppression`. */
class SingleLineComment extends Comment {
  SingleLineComment() { not this.getText().matches("%\n%") }

  predicate hasLocationInfo(
    string filepath, int startline, int startcolumn, int endline, int endcolumn
  ) {
    this.getLocation().hasLocationInfo(filepath, startline, startcolumn, endline, endcolumn)
  }
}

import AS::Make<NonCommentAstNode, SingleLineComment>
